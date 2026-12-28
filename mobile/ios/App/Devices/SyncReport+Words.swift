import Foundation
import SshkmCore

/// What a sync did, a line for each kind of thing.
extension SyncReport {
    /// On this iPhone.
    var here: [LocalizedStringResource] {
        Self.lines(
            logins: logins, environments: environments, others: [shared, folders], hosts: hosts, keysAdded: keysAdded
        )
    }

    /// On the other device, as it said.
    var elsewhere: [LocalizedStringResource] {
        guard let there else { return ["Didn’t say what it changed."] }
        return Self.lines(
            logins: there.logins, environments: there.environments, others: [there.shared, there.folders],
            hosts: there.hosts, keysAdded: there.keysAdded
        )
    }

    /// How much it changed on this iPhone.
    var changes: Int {
        [hosts, logins, environments, shared, folders].reduce(Int(keysAdded)) {
            $0 + Int($1.added) + Int($1.changed) + Int($1.removed)
        }
    }

    /// How many changes weren't made, as the user has to decide about them.
    var waits: Int { Int(conflicts) + Int(deferred) }

    /// What else the user should know or do about it.
    var notes: [LocalizedStringResource] {
        var notes: [LocalizedStringResource] = []
        if !devicesAdded.isEmpty { notes.append("Added to your devices: \(Self.list(devicesAdded))") }
        if !keysDiffer.isEmpty {
            notes.append("Server keys differ for \(Self.list(keysDiffer)). Compare them on your computer.")
        }
        switch vaultNotSynced {
        case .cloud(let service):
            notes.append("The vault wasn’t synced: on that computer it’s in \(service), which keeps it in step.")
        case .version: notes.append("The vault wasn’t synced: update SSH Key Manager on that computer.")
        case nil: break
        }
        return notes
    }

    private static func lines(
        logins: Counts, environments: Counts, others: [Counts], hosts: Counts, keysAdded: UInt32
    ) -> [LocalizedStringResource] {
        var lines: [LocalizedStringResource] = []
        if let took = took(logins) { lines.append("Passwords — \(took)") }
        if let took = took(environments) { lines.append("Environments — \(took)") }
        if let took = took(others) { lines.append("Other items — \(took)") }
        if let took = took(hosts) { lines.append("Servers — \(took)") }
        if keysAdded > 0 { lines.append("Server keys added: \(Int(keysAdded))") }
        return lines.isEmpty ? ["Nothing changed"] : lines
    }

    private static func took(_ counts: Counts) -> String? { took([counts]) }

    /// "added: 1, deleted: 2"; `nil` when nothing changed.
    private static func took(_ counts: [Counts]) -> String? {
        let added = counts.reduce(0) { $0 + Int($1.added) }
        let changed = counts.reduce(0) { $0 + Int($1.changed) }
        let removed = counts.reduce(0) { $0 + Int($1.removed) }
        var said: [String] = []
        if added > 0 { said.append(String(localized: "added: \(added)")) }
        if changed > 0 { said.append(String(localized: "changed: \(changed)")) }
        if removed > 0 { said.append(String(localized: "deleted: \(removed)")) }
        return said.isEmpty ? nil : said.joined(separator: ", ")
    }

    private static func list(_ names: [String]) -> String { names.formatted(.list(type: .and, width: .narrow)) }
}

extension AutoNote {
    /// What a device's row says of automatic syncs with it.
    var text: LocalizedStringResource {
        switch self {
        case .learn: "Syncs automatically after one sync by hand"
        case .old: "Syncs only by hand: its app needs updating"
        case .off: "Syncs only by hand: automatic sync is off there"
        case .failing(let reason): "Didn’t sync automatically: \(String(localized: Self.why(reason)))"
        }
    }

    /// It should have synced.
    var isFailing: Bool { if case .failing = self { true } else { false } }

    private static func why(_ reason: Failure) -> LocalizedStringResource {
        switch reason {
        case .notReached: "can’t reach it"
        case .timedOut: "it stopped answering"
        case .peerLeft, .broken: "the connection broke"
        case .version, .unsupported, .oldRecoveryKey: "its app needs updating"
        case .vaultLocked: "its vault is locked"
        default: "something went wrong"
        }
    }
}
