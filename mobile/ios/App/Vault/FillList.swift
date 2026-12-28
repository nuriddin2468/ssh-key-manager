import AuthenticationServices
import Foundation
import SshkmCore

/// iOS's own list of what it may offer; the tests have one of their own.
protocol FillStore: Sendable {
    /// Whether AutoFill is on for this app in iOS. While it is off, iOS offers
    /// nothing and takes no list, not even an empty one. The one it had may be
    /// back with AutoFill.
    func isOn() async -> Bool
    /// Takes this list in place of the one there.
    func replace(with logins: [FillIdentity]) async throws
}

struct SystemFillStore: FillStore {
    func isOn() async -> Bool { await ASCredentialIdentityStore.shared.state().isEnabled }

    func replace(with logins: [FillIdentity]) async throws {
        try await ASCredentialIdentityStore.shared.replaceCredentialIdentities(
            logins.map {
                ASPasswordCredentialIdentity(
                    serviceIdentifier: ASCredentialServiceIdentifier(identifier: $0.address, type: .URL),
                    user: $0.username, recordIdentifier: $0.id
                )
            }
        )
    }
}

/// Which logins iOS offers by itself above the keyboard: address, user name and
/// id of each, and never a password. iOS keeps the list also while the vault is
/// locked, so it follows the vault: it is given anew after each time the vault
/// opened, and after each change.
@MainActor
final class FillList {
    private let store: any FillStore
    private let settings: UserDefaults
    /// What iOS has, as far as is known.
    private var given: [FillIdentity]?
    /// One at a time, in the order asked for: an older list never comes last.
    private var last: Task<Void, Never>?

    /// What iOS has is of a vault that is gone. In the app's settings, as the
    /// app may end before iOS lets it empty the list.
    private var isOld: Bool {
        get { settings.bool(forKey: "fill-list-is-old") }
        set { settings.set(newValue, forKey: "fill-list-is-old") }
    }

    init(store: any FillStore = SystemFillStore(), settings: UserDefaults = .standard) {
        self.store = store
        self.settings = settings
    }

    /// Gives iOS the logins that `read` finds in the open vault. If it can't be
    /// read, as it locked meanwhile, iOS keeps what it has.
    @discardableResult
    func update(_ read: @escaping @Sendable () async throws -> [FillIdentity]) -> Task<Void, Never> {
        next { [self] in
            guard await store.isOn() else {
                given = nil
                return
            }
            guard let logins = try? await read(), logins != given else { return }
            await give(logins)
        }
    }

    /// There is no vault any more, or another one is to take its place.
    @discardableResult
    func clear() -> Task<Void, Never> {
        next { [self] in
            isOld = true
            await give([])
        }
    }

    /// The user is back in the app, and may have turned AutoFill on: empties
    /// the list if iOS didn't let it before.
    func cameBack() {
        next { [self] in if isOld, await store.isOn() { await give([]) } }
    }

    /// The vault locked. By the next time it opens, the user may have turned
    /// AutoFill off and on, and nobody promises what iOS's list has then.
    func forget() {
        next { [self] in given = nil }
    }

    /// When all that was asked for is done; for the tests.
    func settled() async { await last?.value }

    private func give(_ logins: [FillIdentity]) async {
        do {
            try await store.replace(with: logins)
            given = logins
            isOld = false
        } catch {
            given = nil
        }
    }

    @discardableResult
    private func next(_ work: @escaping @MainActor () async -> Void) -> Task<Void, Never> {
        let task = Task { [last] in
            await last?.value
            await work()
        }
        last = task
        return task
    }
}
