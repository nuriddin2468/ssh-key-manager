import Dispatch
import SshkmCore
import Synchronization

/// What a sync asks the user, while the core waits on a thread of its own. The
/// first reply counts. One that nobody answers is put off.
final class SyncQuestion: Sendable {
    enum What: Equatable {
        /// What needs the user's choice before the sync goes on.
        case review(SyncReview)
        /// Whether servers that run a program, or reach further, may come.
        case hosts([RiskyHost])
        /// Whether variables that make programs load code may come.
        case variables([RiskyEnvironment])
    }

    enum Reply: Sendable {
        case choices(SyncChoices)
        case allowed
        /// All of it waits for a later sync, as what is left unchosen does.
        case later
        /// The sync ends.
        case cancel
    }

    /// The other device.
    let peer: String
    let what: What
    private let given = Mutex<Reply?>(nil)
    private let comes = DispatchSemaphore(value: 0)

    init(_ what: What, from peer: String) {
        self.peer = peer
        self.what = what
    }

    func reply(_ reply: Reply) {
        let counts = given.withLock {
            guard $0 == nil else { return false }
            $0 = reply
            return true
        }
        if counts { comes.signal() }
    }

    /// Blocks until the reply comes, or `patience` is over.
    func wait(_ patience: DispatchTimeInterval) -> Reply {
        if comes.wait(timeout: .now() + patience) == .timedOut { reply(.later) }
        return given.withLock { $0 } ?? .later
    }
}

extension SyncQuestion: Equatable {
    static func == (one: SyncQuestion, other: SyncQuestion) -> Bool { one === other }
}

/// What the user has chosen in a review so far.
struct ReviewChoices: Equatable {
    enum Version { case mine, theirs }

    /// By the server's name.
    var hosts: [String: Version] = [:]
    /// By the item's id.
    var vault: [String: Version] = [:]
    /// Whether to add a risky server.
    var riskyHosts: [String: Bool] = [:]
    /// Whether to add an item with risky variables.
    var riskyVault: [String: Bool] = [:]
    var deletes = false

    /// Only what the user has chosen: the rest waits. A risky change is turned
    /// down, and not asked about again, only by a no of its own.
    var made: SyncChoices {
        SyncChoices(
            mine: Self.keys(hosts, .mine), theirs: Self.keys(hosts, .theirs), apply: Self.keys(riskyHosts, true),
            decline: Self.keys(riskyHosts, false), delete: deletes, vaultMine: Self.keys(vault, .mine),
            vaultTheirs: Self.keys(vault, .theirs), vaultApply: Self.keys(riskyVault, true),
            vaultDecline: Self.keys(riskyVault, false)
        )
    }

    private static func keys<T: Equatable>(_ chosen: [String: T], _ value: T) -> [String] {
        chosen.filter { $0.value == value }.keys.sorted()
    }
}
