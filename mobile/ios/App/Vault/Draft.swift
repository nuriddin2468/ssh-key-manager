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

    private struct Fields: Equatable {
        var title = ""
        var username = ""
        var website = ""
        var notes = ""
        var password = ""
        var otp = ""
        var otpChoice = OtpChoice.keep
    }

    /// The entry changed; `nil` for a new one.
    let entry: Login?
    private(set) var saving = false
    /// What went wrong with the last save, until something is typed.
    private(set) var problem: Problem?

    private var fields: Fields {
        // A field that gets the focus writes back what it has.
        didSet { if fields != oldValue { problem = nil } }
    }
    private let before: Fields

    init() {
        entry = nil
        before = Fields()
        fields = before
    }

    init(changing detail: LoginDetail) {
        entry = detail.login
        before = Fields(
            title: detail.login.title, username: detail.login.username, website: detail.login.url, notes: detail.notes
        )
        fields = before
    }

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

    /// Something would be lost if it went.
    var changed: Bool { fields != before }

    /// Saves it, and returns the entry's id; `nil` if it isn't saved, with
    /// the reason in `problem`. A vault locked meanwhile is no reason to
    /// give: the draft is there when it opens.
    func save(in session: VaultSession) async -> String? {
        guard !saving else { return nil }
        guard !title.trimmed.isEmpty else {
            problem = .emptyTitle
            return nil
        }
        let input = input
        saving = true
        problem = nil
        defer { saving = false }
        do {
            guard let id = entry?.id else { return try await session.change { try await $0.addLogin(input) } }
            try await session.change { try await $0.updateLogin(id, input) }
            return id
        } catch CoreError.Failed(code: .invalidInput, _) where input.otp?.isEmpty == false {
            problem = .badOtp
        } catch CoreError.Failed(code: .vaultLocked, _) {
        } catch {
            problem = Problem(error)
        }
        return nil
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
