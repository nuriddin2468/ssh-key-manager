import Foundation
import Observation
import SshkmCore

/// Syncing by itself with the user's devices (`docs/auto-sync.md`, section 5),
/// while the user has it on and the vault is open. That is only with the app on
/// the screen: leaving it locks the vault.
///
/// When the vault opens, and a moment after a change here, it looks for the
/// user's devices for half a minute and syncs with those that are due, one at a
/// time; the core says which. It asks nothing: what needs the user waits for a
/// sync of their own, and a notice says so. It doesn't count as use either.
@MainActor
@Observable
final class AutoSync {
    /// What the user is at, which no automatic sync gets in the way of.
    enum Hold {
        /// A sync on the screen of devices, or how it ended.
        case sync
        /// A computer's code, to add this iPhone again.
        case code
        /// Another vault is to take the place of the one here.
        case replacing
    }

    private(set) var isOn: Bool
    /// Runs after each automatic sync: what the screen of devices says of them
    /// may be another now.
    @ObservationIgnored var ended: () async -> Void = {}

    private let bridge: any SyncBridge
    private let discovery: any Discovery
    private let session: VaultSession
    private let tell: (Notice) -> Void
    private let now: () -> TimeInterval
    private let pause: (Duration) async -> Void
    private let keep: (Bool) -> Void

    private var isOpen = false
    private(set) var holds: Set<Hold> = []
    /// One this iPhone started is going on.
    private var isSyncing = false
    /// One another device started is.
    private var isAnswering = false

    private var looking: Task<Void, Never>?
    /// `looking` still syncs with what it finds.
    private(set) var isLooking = false
    /// When it stops.
    private var until: TimeInterval = 0
    private var found: [FoundDevice] = []
    /// When `found` changed last.
    private var foundAt: TimeInterval = 0
    /// It was to look, or did, while something held it.
    private var isWanted = false
    /// The wait after a change.
    private var quiet: Task<Void, Never>?
    /// The look's wait for something to do, and how often something came.
    private var resting: Task<Void, Never>?
    private var wakes = 0

    /// What the user was told of since the vault opened, once each: the devices
    /// whose changes wait, and the questions about a lost one.
    private var toldWaits: Set<String> = []
    private var toldLosses: Set<LossQuestion> = []

    /// Bonjour gives a device's addresses one by one, and the first may be of
    /// no use here. Once none came for this long, they are all there.
    private static let answering: TimeInterval = 1
    // The other times are Android's.
    /// How long it looks.
    private static let window: TimeInterval = 30
    /// A device that is due within this time keeps it looking: the core lets as
    /// much pass between two syncs with one device.
    private static let between: TimeInterval = 120
    /// Changes that follow each other sooner than this make one sync.
    private static let settling = Duration.seconds(15)
    /// How long a sync of the user's waits for an automatic one before that is
    /// stopped, and then for it to stop.
    private static let patience: (way: TimeInterval, stop: TimeInterval) = (120, 15)

    /// `keep`: keeps the user's choice for the next start.
    init(
        bridge: any SyncBridge, session: VaultSession, discovery: any Discovery = Bonjour(),
        isOn: Bool = AutoSync.chosen, keep: @escaping (Bool) -> Void = { AutoSync.chosen = $0 },
        now: @escaping () -> TimeInterval = { Moment.now().uptime },
        pause: @escaping (Duration) async -> Void = { try? await Task.sleep(for: $0) },
        tell: @escaping (Notice) -> Void
    ) {
        self.bridge = bridge
        self.session = session
        self.discovery = discovery
        self.isOn = isOn
        self.keep = keep
        self.now = now
        self.pause = pause
        self.tell = tell
    }

    /// The user's choice in the app's settings (`UserDefaults`): off until they
    /// turn it on, and it stays when the vault is replaced.
    nonisolated static var chosen: Bool {
        get { UserDefaults.standard.bool(forKey: "auto-sync") }
        set { UserDefaults.standard.set(newValue, forKey: "auto-sync") }
    }

    /// The user turns it on or off. On, it starts with the next opening of the
    /// vault or change, not at once.
    func turn(_ on: Bool) {
        guard on != isOn else { return }
        isOn = on
        keep(on)
        bridge.turnAuto(on)
        if !on { stop() }
    }

    /// The vault opened.
    func opened() {
        isOpen = true
        look()
    }

    /// It locked. What was due stays so for the next time.
    func closed() {
        isOpen = false
        toldWaits = []
        toldLosses = []
        stop()
    }

    /// The user changed something here that the other devices are to get.
    func changed() {
        guard isOn else { return }
        bridge.autoChanged()
        quiet?.cancel()
        quiet = Task {
            await pause(Self.settling)
            if !Task.isCancelled { look() }
        }
    }

    func hold(_ what: Hold, _ on: Bool) {
        guard on != holds.contains(what) else { return }
        if on { holds.insert(what) } else { holds.remove(what) }
        if on, isLooking { isWanted = true }
        // A sync the user starts waits its turn. The others can't: pairing needs
        // the core, which has one conversation at a time.
        if on, what != .sync { cancel() }
        wake()
        if isWanted { look() }
    }

    /// An automatic sync that another device started asks to go on. If it may,
    /// it does until `answered`.
    func answers() -> Bool {
        guard goesOn, !isSyncing else { return false }
        isAnswering = true
        return true
    }

    func answered(_ end: SyncEnd) {
        isAnswering = false
        Task { await finish(end) }
    }

    /// Runs `work`, a sync the user started, and again while an automatic one is
    /// in its way: that is over in seconds, or stopped after a while. `isOver`:
    /// the user doesn't want it any more.
    func makingWay(unless isOver: () -> Bool, _ work: () async throws -> SyncEnd) async throws -> SyncEnd {
        let start = now()
        var isStopped = false
        while true {
            let end = try await work()
            let waited = now() - start
            guard case .failed(_, .busy) = end, waited < Self.patience.way + Self.patience.stop else { return end }
            if waited >= Self.patience.way, !isStopped {
                isStopped = true
                bridge.cancel()
            }
            await pause(.milliseconds(500))
            if isOver() { return .failed(peer: nil, reason: .cancelled) }
        }
    }

    /// Whether an automatic sync may go on now.
    private var goesOn: Bool { isOn && isOpen && holds.isEmpty }

    /// Looks for the user's devices, or goes on with it from now.
    private func look() {
        guard isOn, isOpen else { return }
        guard holds.isEmpty else {
            isWanted = true
            return
        }
        isWanted = false
        until = max(until, now() + Self.window)
        wake()
        guard !isLooking else { return }
        isLooking = true
        let before = looking
        looking = Task {
            // Its sync may take a moment to stop.
            await before?.value
            if !Task.isCancelled { await syncWithFound() }
        }
    }

    private func syncWithFound() async {
        found = []
        do {
            // Until the end of this block, or once `looking` is cancelled.
            async let _ = find()
            await syncWithDue()
            // Before the wait for `find` to end: what comes meanwhile starts
            // the next look. One that was stopped has made way for it already.
            if !Task.isCancelled { isLooking = false }
        }
        await bridge.autoPresent([])
    }

    private func find() async {
        for await what in discovery.look() {
            guard case .services(let services) = what else { continue }
            let here = (try? await bridge.recognize(services)) ?? []
            guard !Task.isCancelled else { return }
            if here != found { (found, foundAt) = (here, now()) }
            wake()
        }
    }

    private func syncWithDue() async {
        while !Task.isCancelled {
            let (seen, here) = (wakes, found)
            await bridge.autoPresent(here)
            let next = holds.isEmpty ? await bridge.autoNext() : .idle
            let left = until - now()
            guard left > 0, !Task.isCancelled else { return }
            var wait = left
            switch next {
            case .sync(let key):
                let more = foundAt + Self.answering - now()
                if more > 0 {
                    wait = min(more, left)
                } else if let device = here.first(where: { $0.key == key }) {
                    guard await sync(with: device) else { return }
                    continue
                }
            case .at(let milliseconds):
                let after = TimeInterval(milliseconds) / 1000
                // A second more, to be there when the time comes.
                if after <= Self.between { until = max(until, now() + after + 1) }
                wait = min(after, until - now())
            case .idle: break
            }
            if wakes == seen { await rest(wait) }
        }
    }

    private func rest(_ seconds: TimeInterval) async {
        let rest = Task { await pause(.seconds(seconds)) }
        resting = rest
        await withTaskCancellationHandler { await rest.value } onCancel: { rest.cancel() }
    }

    private func wake() {
        wakes += 1
        resting?.cancel()
    }

    /// `false` if this iPhone's device key can't be read.
    private func sync(with device: FoundDevice) async -> Bool {
        isSyncing = true
        // Nobody watches it: the core asks only whether it may go on, and that
        // after its cancel would count.
        let talk = SyncTalk(takes: { [weak self] in self?.goesOn == true }) {
            if case .asks(let question) = $0 { question.reply(.later) }
        }
        let end = try? await bridge.autoSync(device, talk)
        isSyncing = false
        if let end { await finish(end) }
        return end != nil
    }

    /// An automatic sync ended: what shows the vault first, then the user hears
    /// of it, if there is something to say.
    private func finish(_ end: SyncEnd) async {
        switch end {
        case .synced(let peer, let report, let key):
            if report.changes > 0 { await session.synced(byUser: false) }
            guard isOpen else { break }
            let waits = report.waits > 0 && toldWaits.insert(key).inserted
            if let peer, report.changes > 0 || waits {
                tell(.synced(peer, changes: report.changes, waits: waits))
            }
        case .failed(_, .lossAsked):
            let questions = (try? await bridge.lossQuestions()) ?? []
            guard isOpen, let question = questions.first(where: { !toldLosses.contains($0) }) else { break }
            toldLosses.formUnion(questions)
            tell(.asksLoss(by: question.by.name, question.device.name))
        case .failed: break
        }
        await ended()
    }

    private func stop() {
        quiet?.cancel()
        looking?.cancel()
        isLooking = false
        isWanted = false
        until = 0
        cancel()
    }

    /// Ends an automatic sync, at its next step.
    private func cancel() {
        if isSyncing || isAnswering { bridge.cancel() }
    }
}
