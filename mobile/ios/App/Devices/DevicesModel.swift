import Foundation
import Observation
import SshkmCore

/// Where a sync stands, as the Devices screen shows it.
enum SyncState: Equatable {
    case idle
    /// With the device of this name, once it is known.
    case running(String?)
    /// It waits for the user.
    case asking(SyncQuestion)
    case done(String?, SyncReport)
    case failed(Problem)

    /// Also while it waits for the user.
    var isRunning: Bool {
        switch self {
        case .running, .asking: true
        case .idle, .done, .failed: false
        }
    }
}

/// The user's devices, and syncing with them. While its screen is on, the app
/// looks for them, and they can find this iPhone and sync with it. A sync goes
/// on without the screen, but not without the app: that locks the vault.
@MainActor
@Observable
final class DevicesModel {
    /// What looking for the user's devices came to.
    enum Sight: Equatable {
        case looking
        case found
        /// For a while now.
        case nothing
        /// iOS keeps the app off the local network.
        case denied
        /// The iPhone is in no network with others.
        case offline
    }

    private(set) var devices: [MyDevice] = []
    /// Whether `devices` has been read.
    private(set) var loaded = false
    /// Those of them on the network now, by key.
    private(set) var found: [String: FoundDevice] = [:]
    /// Others can find this iPhone now.
    private(set) var isReachable = false { didSet { bridge.autoReachable(isReachable) } }
    /// Why the devices couldn't be read.
    private(set) var problem: Problem?
    private(set) var sync = SyncState.idle { didSet { holdAuto() } }
    /// What the user's other devices say of a lost one. This iPhone syncs with
    /// neither until the user answers.
    private(set) var questions: [LossQuestion] = []

    /// The syncs that nobody starts.
    let auto: AutoSync
    private let bridge: any SyncBridge
    private let discovery: any Discovery
    private let session: VaultSession
    private let networks: () -> [LocalNetwork]
    private let pause: (Duration) async -> Void
    /// Keeps the name the user gave this iPhone.
    private let keepName: (String) -> Void

    private var staying: Task<Void, Never>?
    private var looking: Task<Void, Never>?
    private var isDenied = false
    private var isOffline = false
    /// It has looked for as long as a device needs to answer.
    private var hasLooked = false
    /// Counts the syncs: how one ended isn't shown over the next.
    private var turn = 0
    /// The one going on is to end: it asks nothing any more.
    private var isCancelled = false
    /// How many screens show this: one closes after the next has opened.
    private var screens = 0 { didSet { holdAuto() } }

    /// How long a device on the network may take to answer.
    private static let patience = Duration.seconds(8)
    /// How often it looks at its names, which change every ten minutes, and at
    /// the networks.
    private static let step = Duration.seconds(5)

    init(
        bridge: any SyncBridge, session: VaultSession, auto: AutoSync, discovery: any Discovery = Bonjour(),
        networks: @escaping () -> [LocalNetwork] = LocalNetworks.current,
        pause: @escaping (Duration) async -> Void = { try? await Task.sleep(for: $0) },
        keepName: @escaping (String) -> Void = { DeviceName.chosen = $0 }
    ) {
        self.bridge = bridge
        self.session = session
        self.auto = auto
        self.discovery = discovery
        self.networks = networks
        self.pause = pause
        self.keepName = keepName
        auto.ended = { [weak self] in
            if let self, screens > 0 { await load() }
        }
    }

    /// Turns automatic syncs on or off; what the rows say goes by that.
    func turnAuto(_ on: Bool) {
        auto.turn(on)
        Task { await load() }
    }

    /// No automatic sync over one the user sees.
    private func holdAuto() {
        auto.hold(.sync, sync.isRunning || sync != .idle && screens > 0)
    }

    /// This iPhone is one of the user's devices, as far as is known.
    var isAdded: Bool { !loaded || devices.isEmpty || devices.contains(where: \.this) }

    var sight: Sight {
        if !found.isEmpty { return .found }
        if isOffline { return .offline }
        if isDenied { return .denied }
        return hasLooked ? .nothing : .looking
    }

    /// The Devices screen is on, until this is cancelled.
    func stay() async {
        let before = staying
        let stay = Task {
            // What it opened closes first.
            await before?.value
            guard !Task.isCancelled else { return }
            await load()
            async let looks: Void = look()
            async let waits: Void = beFound()
            _ = await (looks, waits)
        }
        staying = stay
        screens += 1
        await withTaskCancellationHandler { await stay.value } onCancel: { stay.cancel() }
        screens -= 1
        // The sync goes on without the screen, but nobody can answer.
        if screens == 0, case .asking = sync { reply(.later) }
    }

    /// Syncs with the device of `key`, if it is on the network.
    func sync(with key: String) {
        guard let device = found[key], !sync.isRunning else { return }
        turn += 1
        isCancelled = false
        let mine = turn
        sync = .running(devices.first { $0.key == key }?.name)
        Task {
            var end = SyncEnd.failed(peer: nil, reason: .cancelled)
            let talk = SyncTalk { [weak self] in self?.heard($0, mine) }
            do {
                end = try await auto.makingWay {
                    isCancelled || turn != mine
                } _: {
                    try await bridge.sync(device, talk)
                }
            } catch {
                problem = .deviceKey
            }
            // It may be elsewhere by now.
            if case .failed(_, .notReached) = end { looking?.cancel() }
            await finish(end, mine)
        }
    }

    /// The user's reply to what the sync asks (`SyncState.asking`).
    func reply(_ reply: SyncQuestion.Reply) {
        guard case .asking(let question) = sync else { return }
        sync = .running(question.peer)
        question.reply(reply)
    }

    /// A field of a conflict under review; `nil` if it can't be shown.
    func value(_ item: String, _ field: String, theirs: Bool) async -> String? {
        try? await bridge.value(item, field, theirs: theirs)
    }

    /// Ends the sync. What it asked is decided neither way.
    func cancel() {
        isCancelled = true
        // First, or the sync would go on with the reply.
        bridge.cancel()
        reply(.cancel)
    }

    /// The app leaves the screen, and the vault locks.
    func leave() {
        if sync.isRunning { cancel() }
    }

    /// The user has seen how the sync ended.
    func dismiss() {
        if !sync.isRunning { sync = .idle }
    }

    func rename(_ name: String) async {
        guard let kept = try? await bridge.rename(name) else { return }
        keepName(kept)
        auto.changed()
        await load()
    }

    /// Removes a device from the user's. Says what went wrong, if anything did.
    func remove(_ device: MyDevice) async -> Problem? {
        do {
            try await bridge.remove(device.key)
        } catch CoreError.Failed(code: .notFound, _) {
            // Another device removed it already.
        } catch {
            return Problem(error)
        }
        found[device.key] = nil
        auto.changed()
        await load()
        return nil
    }

    /// What came of the user's answer to a question about a lost device.
    enum LossEnd: Equatable {
        case done
        /// Answered already, or one of the two was removed meanwhile.
        case closed
        case failed(Problem)
    }

    /// The user answers such a question; `yes` where that marks one lost.
    func answer(_ question: LossQuestion, _ answer: LossAnswer, _ yes: Authorization? = nil) async -> LossEnd {
        var end = LossEnd.done
        do {
            try await bridge.answer(question, answer, yes)
        } catch CoreError.Failed(code: .notFound, _) {
            end = .closed
        } catch {
            return .failed(Problem(error))
        }
        // The other devices hear of it, and syncing with the two goes on.
        auto.changed()
        await session.synced()
        await load()
        return end
    }

    /// Whether a question about a lost device is about this one, or is its own.
    func isAsked(about device: MyDevice) -> Bool {
        questions.contains { [$0.device.key, $0.by.key].contains(device.key) }
    }

    /// The user says that a device which came through a lost one is theirs.
    func isMine(_ device: MyDevice) async {
        try? await bridge.isMine(device.key)
        await load()
    }

    private func load() async {
        do {
            devices = try await bridge.myDevices(here: Array(found.keys))
            questions = try await bridge.lossQuestions()
            loaded = true
            problem = nil
        } catch CoreError.Failed(code: .vaultLocked, _) {
            // The screen goes with the vault.
        } catch {
            problem = error is CoreError ? Problem(error) : .deviceKey
        }
        if loaded, devices.contains(where: \.this) { await bridge.removeReplaced() }
    }

    private func look() async {
        defer {
            found = [:]
            hasLooked = false
            isDenied = false
        }
        while !Task.isCancelled {
            let looking = Task {
                async let waits: Void = waitForAnswers()
                for await what in discovery.look() { await saw(what) }
                await waits
            }
            self.looking = looking
            await withTaskCancellationHandler { await looking.value } onCancel: { looking.cancel() }
        }
    }

    private func waitForAnswers() async {
        await pause(Self.patience)
        if !Task.isCancelled { hasLooked = true }
    }

    private func saw(_ what: Found) async {
        switch what {
        case .denied: isDenied = true
        case .services(let services):
            isDenied = false
            let here = (try? await bridge.recognize(services)) ?? []
            guard !Task.isCancelled else { return }
            let before = Set(found.keys)
            found = Dictionary(here.map { ($0.key, $0) }) { $1 }
            // What their rows say depends on it.
            if before != Set(found.keys) { await load() }
        }
    }

    /// Listens on a port and announces it, again when the names change or the
    /// iPhone is in another network, or when Bonjour refused.
    private func beFound() async {
        let talk = SyncTalk(takes: { [weak self] in self?.auto.answers() == true }) { [weak self] in self?.heard($0, nil) }
        var port: UInt16?
        var here: [LocalNetwork] = []
        var names: [String] = []
        var announcing: Task<Void, Never>?
        defer {
            announcing?.cancel()
            bridge.stopListening()
            isReachable = false
        }
        while !Task.isCancelled {
            let now = (networks(), (try? await bridge.presenceNames()) ?? [])
            isOffline = now.0.isEmpty
            if now.0 != here || port == nil {
                port = now.1.isEmpty ? nil : try? await bridge.listen(talk)
                (here, names) = (now.0, [])
            }
            guard !Task.isCancelled else { return }
            if now.1 != names || !isReachable {
                announcing?.cancel()
                isReachable = false
                names = now.1
                if let port, !names.isEmpty {
                    let said = discovery.announce(names, port: port)
                    announcing = Task {
                        for await reachable in said where !Task.isCancelled { isReachable = reachable }
                    }
                }
            }
            await pause(Self.step)
        }
    }

    /// `mine`: which sync says it, `nil` for one another device started. Only
    /// one started here asks: the other device's user decides in the rest.
    private func heard(_ event: SyncTalk.Event, _ mine: Int?) {
        switch event {
        case .started(let peer, let incoming):
            if incoming {
                turn += 1
                isCancelled = false
            }
            sync = .running(peer)
        case .asks(let question):
            guard mine == turn, sync.isRunning, screens > 0, !isCancelled else { return question.reply(.later) }
            sync = .asking(question)
        case .answered(let question):
            if sync == .asking(question) { sync = .running(question.peer) }
        case .ended(let end):
            let mine = turn
            Task { await finish(end, mine) }
        // Nothing showed it.
        case .autoEnded(let end): auto.answered(end)
        }
    }

    private func finish(_ end: SyncEnd, _ mine: Int) async {
        if turn == mine { reply(.later) }
        // The lists first, then how it ended.
        await session.synced()
        await load()
        // Another device may have started one meanwhile.
        guard turn == mine else { return }
        switch end {
        case .synced(let peer, let report, _): sync = .done(peer, report)
        case .failed(_, .cancelled):
            if case .unlocked = session.state { sync = .idle } else { sync = .failed(.syncing(.vaultLocked)) }
        // The question itself is on the screen now.
        case .failed(_, .lossAsked) where !questions.isEmpty: sync = .idle
        case .failed(_, let reason): sync = .failed(.syncing(reason))
        }
    }
}
