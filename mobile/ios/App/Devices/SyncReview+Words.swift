import Foundation
import SshkmCore

extension SyncReview {
    /// The servers and the vault's items that the other device deleted, by
    /// name.
    var deletions: [String] {
        let vault = vaultDeletions.map {
            // It would go for good.
            $0.fromBin ? String(localized: "\($0.label) (from the recycle bin)") : $0.label
        }
        return (hostDeletions + vault).sorted { $0.localizedStandardCompare($1) == .orderedAscending }
    }
}

extension HostConflict {
    func story(_ peer: String) -> LocalizedStringResource { told(deletedHere, deletedThere, peer) }
}

extension VaultItemConflict {
    func story(_ peer: String) -> LocalizedStringResource {
        toBin ? "Changed here, moved to the recycle bin on \(peer)" : told(deletedHere, deletedThere, peer)
    }

    /// What differs, each once: several of the core's fields may go by one name.
    var differing: String {
        var names: [String] = []
        for field in fields {
            let name = field.name(in: kind)
            if !names.contains(name) { names.append(name) }
        }
        return names.formatted(.list(type: .and, width: .narrow))
    }
}

private func told(_ deletedHere: Bool, _ deletedThere: Bool, _ peer: String) -> LocalizedStringResource {
    if deletedHere { return "Deleted here, changed on \(peer)" }
    return deletedThere ? "Changed here, deleted on \(peer)" : "Changed here and on \(peer)"
}

extension ConflictField {
    /// What the field is for people, as the desktop app says it.
    func name(in item: VaultItemKind) -> String {
        if id.hasPrefix("a:") { return String(localized: "File \(label)") }
        if id.hasPrefix("s:") { return text(in: item) }
        switch id {
        case "cd:sshkm.env": return String(localized: "Variable order and notes")
        case "cd:sshkm.env.files": return String(localized: ".env files")
        case "cd:sshkm.env.part": return String(localized: "Part")
        case "group": return String(localized: "Folder")
        case "tags": return String(localized: "Tags")
        case "name": return String(localized: "Name")
        case "notes": return String(localized: "Notes")
        case "icon", "fg", "bg", "overrideUrl", "autotype", "expiry", "qualityCheck", "sequence", "search":
            return String(localized: "Look and settings")
        default: return id.hasPrefix("cd:") ? String(localized: "Other data") : label
        }
    }

    private func text(in item: VaultItemKind) -> String {
        let name = String(id.dropFirst(2))
        if item == .shared, name == "Password" { return String(localized: "Value") }
        // A variable of an environment may go by any other name.
        if item == .environment, !["Title", "Notes", "Password"].contains(name) { return label }
        switch name {
        case "Title": return String(localized: "Title")
        case "UserName": return String(localized: "User name")
        case "Password": return String(localized: "Password")
        case "URL": return String(localized: "Website")
        case "Notes": return String(localized: "Notes")
        case "otp", "Unrecognized 2FA secret": return String(localized: "2FA secret")
        case "sshkm.kind", "sshkm.host", "sshkm.fingerprint": return String(localized: "Server or key")
        default: return label
        }
    }
}
