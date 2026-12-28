import Dispatch
import SshkmCore

/// What syncing asks of this iPhone as one of the user's devices; the tests
/// have one of their own.
protocol SyncBridge: Sendable {
    /// The user's devices, this iPhone among them. `here`: the keys of those on
    /// the network now.
    func myDevices(here: [String]) async throws -> [MyDevice]
    /// Which of `services` are the user's devices.
    func recognize(_ services: [FoundService]) async throws -> [FoundDevice]
    /// The names this iPhone is announced under now; none when it has nobody to
    /// sync with. They change every ten minutes.
    func presenceNames() async throws -> [String]
    /// Lets the user's devices, and nobody else, start a sync with this iPhone.
    /// Gives the port.
    func listen(_ ui: any SyncUi) async throws -> UInt16
    func stopListening()
    /// Syncs with one of the user's devices; ends when the sync does. Throws if
    /// this iPhone's device key can't be read.
    func sync(_ device: FoundDevice, _ ui: any SyncUi) async throws -> SyncEnd
    /// Ends the conversation going on.
    func cancel()

    /// The user turned automatic syncs on or off.
    func turnAuto(_ on: Bool)
    /// The user's devices found, for the core to say which are due; none once
    /// nobody looks.
    func autoPresent(_ found: [FoundDevice]) async
    /// The user changed something here.
    func autoChanged()
    /// What automatic syncs are to do now.
    func autoNext() async -> AutoNext
    /// Syncs with a device that is due, and asks nothing; ends and throws as
    /// `sync` does.
    func autoSync(_ device: FoundDevice, _ ui: any SyncUi) async throws -> SyncEnd
    /// Whether the user's devices can reach this iPhone now. While they can't, it
    /// doesn't leave them the first try.
    func autoReachable(_ reachable: Bool)

    /// Gives this iPhone another name, and says how the core took it.
    func rename(_ name: String) async throws -> String
    /// Removes a device from the user's.
    func remove(_ device: String) async throws
    /// A field of a conflict under review, by its id, as this iPhone or the
    /// other device has it. Throws for one the review doesn't show.
    func value(_ item: String, _ field: String, theirs: Bool) async throws -> String
    /// What the user's other devices say of a lost one, still to be answered.
    func lossQuestions() async throws -> [LossQuestion]
    /// The user's answer. One that marks a device lost needs their `yes`.
    /// Not found: nothing asks that any more.
    func answer(_ question: LossQuestion, _ answer: LossAnswer, _ yes: Authorization?) async throws
    /// The user says that a device which came through a lost one is theirs.
    func isMine(_ device: String) async throws
    /// Removes what this iPhone was before its vault was replaced, once it is
    /// one of the user's devices again.
    func removeReplaced() async
    /// Right after `master` opened the vault: puts it under the recovery key a
    /// sync brought, if one waits.
    func takeRecoveryKey(_ master: String) async throws
    /// Whether such a key waits: the vault still opens with the one before.
    func hasNewerRecoveryKey() async -> Bool
}

typealias DeviceBridge = PairingBridge & SyncBridge

/// What the core tells and asks in a sync, on threads of its own.
final class SyncTalk: SyncUi {
    enum Event: Sendable {
        case started(with: String?, incoming: Bool)
        /// A sync another device started ended.
        case ended(SyncEnd)
        /// The core waits for the user's reply.
        case asks(SyncQuestion)
        /// It waits no more: the user replied, or took too long.
        case answered(SyncQuestion)
        /// An automatic sync another device started ended.
        case autoEnded(SyncEnd)
    }

    /// How long the user may take: a little less than the core gives them for
    /// a review. Without an end, a question nobody answers would keep the
    /// vault open.
    static let patience = DispatchTimeInterval.seconds(170)

    private let takes: @MainActor () -> Bool
    private let tell: @MainActor (Event) -> Void
    private let patience: DispatchTimeInterval

    /// `tell` hears of each event in order; `takes` says whether an automatic
    /// sync may go on.
    init(
        patience: DispatchTimeInterval = SyncTalk.patience, takes: @escaping @MainActor () -> Bool = { false },
        _ tell: @escaping @MainActor (Event) -> Void
    ) {
        self.patience = patience
        self.takes = takes
        self.tell = tell
    }

    private func say(_ event: Event) {
        DispatchQueue.main.async { [tell] in tell(event) }
    }

    func started(peer: String?, incoming: Bool) { say(.started(with: peer, incoming: incoming)) }
    func ended(end: SyncEnd) { say(.ended(end)) }

    private func ask(_ what: SyncQuestion.What, _ peer: String) -> SyncQuestion.Reply {
        let question = SyncQuestion(what, from: peer)
        say(.asks(question))
        let reply = question.wait(patience)
        say(.answered(question))
        return reply
    }

    func decide(peer: String, review: SyncReview) -> SyncChoices? {
        switch ask(.review(review), peer) {
        case .choices(let choices): choices
        case .cancel: nil
        // What is in none of the lists waits.
        case .later, .allowed: ReviewChoices().made
        }
    }

    // A no puts them off: the core asks again at the next sync.
    func allowRiskyHosts(peer: String, hosts: [RiskyHost]) -> Bool {
        if case .allowed = ask(.hosts(hosts), peer) { true } else { false }
    }
    func allowRiskyVariables(peer: String, environments: [RiskyEnvironment]) -> Bool {
        if case .allowed = ask(.variables(environments), peer) { true } else { false }
    }

    // On the main thread, so that a lock comes before the answer or cancels
    // the sync after it. That thread never waits for the core's.
    func takesAuto() -> Bool { DispatchQueue.main.sync { MainActor.assumeIsolated { takes() } } }
    func autoEnded(end: SyncEnd) { say(.autoEnded(end)) }
}
