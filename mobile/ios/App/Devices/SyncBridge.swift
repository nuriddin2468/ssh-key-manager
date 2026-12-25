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
    /// Gives this iPhone another name, and says how the core took it.
    func rename(_ name: String) async throws -> String
    /// Removes a device from the user's.
    func remove(_ device: String) async throws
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
    }

    private let tell: @MainActor (Event) -> Void

    /// `tell` hears of each event in order.
    init(_ tell: @escaping @MainActor (Event) -> Void) { self.tell = tell }

    private func say(_ event: Event) {
        DispatchQueue.main.async { [tell] in tell(event) }
    }

    func started(peer: String?, incoming: Bool) { say(.started(with: peer, incoming: incoming)) }
    func ended(end: SyncEnd) { say(.ended(end)) }

    /// Until the app can ask, all that needs the user waits for a later sync:
    /// what is in none of the lists does.
    func decide(peer _: String, review _: SyncReview) -> SyncChoices? {
        SyncChoices(
            mine: [], theirs: [], apply: [], decline: [], delete: false, vaultMine: [], vaultTheirs: [], vaultApply: [],
            vaultDecline: []
        )
    }
    func allowRiskyHosts(peer _: String, hosts _: [RiskyHost]) -> Bool { false }
    func allowRiskyVariables(peer _: String, environments _: [RiskyEnvironment]) -> Bool { false }

    /// The app doesn't sync by itself yet.
    func takesAuto() -> Bool { false }
    func autoEnded(end _: SyncEnd) {}
}
