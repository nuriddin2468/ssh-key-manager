import Foundation
import Observation
import SshkmCore

/// A new entry, or an existing one being changed. An existing password is
/// never read into it: its field starts empty, and what is typed replaces it.
///
/// It outlives a lock (`Place`): the user may have left for another app to
/// copy what they are about to paste here.
@MainActor
@Observable
final class Draft: Identifiable {
    /// What happens to the 2FA secret an entry has.
    enum OtpChoice: Hashable, CaseIterable { case keep, replace, remove }

    /// What the user changed here and a sync has changed too since.
    enum Clash: CaseIterable {
        case title, username, password, website, otp, notes
        /// A sync moved the entry to the recycle bin.
        case bin
    }

    private struct Fields: Equatable {
        var title = ""
        var username = ""
        var website = ""
        var notes = ""
        var password = ""
        var otp = ""
        var otpChoice = OtpChoice.keep

        init() {}

        init(_ detail: LoginDetail) {
            title = detail.login.title
            username = detail.login.username
            website = detail.login.url
            notes = detail.notes
        }
    }

    /// The entry being changed, as it was when it was read; `nil` for a new one.
    private var seen: LoginDetail?
    private(set) var saving = false
    /// What the user has to choose about before this is saved.
    private(set) var clashes: [Clash] = []
    /// It was opened from the recycle bin, where saving leaves it.
    private let wasInBin: Bool
    /// What went wrong with the last save, until something is typed.
    private(set) var problem: Problem?

    private var fields: Fields {
        // A field that gets the focus writes back what it has.
        didSet { if fields != oldValue { problem = nil } }
    }
    private var before: Fields

    init() {
        wasInBin = false
        before = Fields()
        fields = Fields()
    }

    init(changing detail: LoginDetail) {
        seen = detail
        wasInBin = detail.login.inTrash
        before = Fields(detail)
        fields = Fields(detail)
    }

    /// The entry changed; `nil` for a new one.
    var entry: Login? { seen?.login }

    var title: String { get { fields.title } set { fields.title = newValue } }
    var username: String { get { fields.username } set { fields.username = newValue } }
    var website: String { get { fields.website } set { fields.website = newValue } }
    var notes: String { get { fields.notes } set { fields.notes = newValue } }
    var password: String { get { fields.password } set { fields.password = newValue } }
    var otp: String { get { fields.otp } set { fields.otp = newValue } }
    var otpChoice: OtpChoice {
        get { fields.otpChoice }
        set {
            fields.otpChoice = newValue
            if newValue != .replace { fields.otp = "" }
        }
    }

    /// Saving takes the entry out of the recycle bin: a sync put it there, and
    /// the user was told (`Clash.bin`).
    private var restores: Bool { !wasInBin && entry?.inTrash == true }

    /// Something would be lost if it went.
    var changed: Bool { fields != before }

    /// Saves it, and returns the entry's id; `nil` if it isn't saved, with
    /// the reason in `problem`. A vault locked meanwhile is no reason to
    /// give: the draft is there when it opens. Where a sync changed what the
    /// user did too, that is in `clashes`; what only it changed is taken over.
    func save(in session: VaultSession) async -> String? {
        guard !saving else { return nil }
        guard !title.trimmed.isEmpty else {
            problem = .emptyTitle
            return nil
        }
        saving = true
        problem = nil
        clashes = []
        defer { saving = false }
        do {
            guard entry != nil else { return try await session.change { [input] in try await $0.addLogin(input) } }
            while let seen {
                do {
                    try await session.change { [input, restores] in
                        try await $0.updateLogin(seen, input, restores: restores)
                    }
                    return seen.login.id
                } catch CoreError.Failed(code: .conflict, let detail) {
                    let now = try await session.read { try await $0.login(seen.login.id) }
                    // It was the vault's file then.
                    if now == seen { throw CoreError.Failed(code: .conflict, detail: detail) }
                    clashes = take(now)
                    if !clashes.isEmpty { return nil }
                }
            }
        } catch CoreError.Failed(code: .invalidInput, _) where !otp.trimmed.isEmpty {
            problem = .badOtp
        } catch CoreError.Failed(code: .vaultLocked, _) {
        } catch {
            problem = Problem(error)
        }
        return nil
    }

    /// What clashes becomes as the sync left it. The rest stays as typed, and
    /// nothing is saved yet.
    func takeTheirs() {
        for clash in clashes {
            if let field = Self.texts[clash] {
                fields[keyPath: field] = before[keyPath: field]
            } else if clash == .password {
                fields.password = ""
            } else if clash == .otp {
                otpChoice = .keep
                fields.otp = ""
            }
        }
        clashes = []
    }

    /// The user knows of the clashes, and what they typed stays: the next save
    /// has all of it.
    func goOn() { clashes = [] }

    private static let texts: [Clash: WritableKeyPath<Fields, String>] = [
        .title: \.title, .username: \.username, .website: \.website, .notes: \.notes,
    ]

    /// Goes on from the entry as it is `now`: takes over what the user hasn't
    /// changed here. Gives what they have.
    private func take(_ now: LoginDetail) -> [Clash] {
        guard let old = seen else { return [] }
        let theirs = Fields(now)
        let (mine, base) = (fields, before)
        let clashes = Clash.allCases.filter { clash in
            switch clash {
            case .title, .username, .website, .notes:
                guard let field = Self.texts[clash], theirs[keyPath: field] != base[keyPath: field] else { return false }
                if mine[keyPath: field] == base[keyPath: field] {
                    fields[keyPath: field] = theirs[keyPath: field]
                    return false
                }
                return mine[keyPath: field] != theirs[keyPath: field]
            case .password: return !mine.password.isEmpty && now.passwordMark != old.passwordMark
            case .otp:
                let changes = mine.otpChoice == .remove ? now.login.hasOtp : !mine.otp.trimmed.isEmpty
                return changes && now.otpMark != old.otpMark
            case .bin: return now.login.inTrash && !old.login.inTrash
            }
        }
        // Typed for an entry that had none, it would replace one now.
        if now.login.hasOtp, mine.otpChoice == .keep, !mine.otp.trimmed.isEmpty { fields.otpChoice = .replace }
        // Removed on both.
        if !now.login.hasOtp, mine.otpChoice == .remove { fields.otpChoice = .keep }
        seen = now
        before = theirs
        return clashes
    }

    private var input: LoginInput {
        let typed = otp.trimmed
        let secret: String? =
            switch otpChoice {
            case .remove: ""
            // Nothing typed changes nothing.
            case .keep where entry?.hasOtp == true: nil
            case .keep, .replace: typed.isEmpty ? nil : typed
            }
        return LoginInput(
            title: title.trimmed, username: username.trimmed, url: website.trimmed, notes: notes,
            password: password.isEmpty ? nil : password, otp: secret
        )
    }
}

extension String {
    fileprivate var trimmed: String { trimmingCharacters(in: .whitespacesAndNewlines) }
}
