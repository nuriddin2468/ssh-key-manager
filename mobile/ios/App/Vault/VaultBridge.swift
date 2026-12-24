import Foundation
import SshkmCore

/// What the app asks of the core's vault; the tests have one of their own.
protocol VaultBridge: Sendable {
    func info() async throws -> VaultInfo
    func setMasterPassword(_ master: String) async throws
    func unlock(_ master: String) async throws
    func lock() async
    func logins() async throws -> [Login]
    #if DEBUG
        func receiveTestVault() async throws
    #endif
}

/// The core's vault. Its calls block (opening one takes about half a second
/// and 128 MiB), so they run on a queue of their own, in order, and never on
/// Swift's shared threads or the main one.
actor CoreVault: VaultBridge {
    private let queue = DispatchSerialQueue(label: "dev.sshkeymanager.vault", qos: .userInitiated)
    private let vault: PhoneVault

    nonisolated var unownedExecutor: UnownedSerialExecutor { queue.asUnownedSerialExecutor() }

    init(folder: URL) {
        vault = PhoneVault(folder: folder.path)
    }

    func info() throws -> VaultInfo { try vault.info() }
    func setMasterPassword(_ master: String) throws { try vault.setMasterPassword(master: master) }
    func unlock(_ master: String) throws { try vault.unlock(master: master) }
    func lock() { vault.lock() }
    func logins() throws -> [Login] { try vault.logins() }

    #if DEBUG
        func receiveTestVault() throws {
            try vault.receiveTestVault(scratch: FileManager.default.temporaryDirectory.path)
        }
    #endif
}

/// Stands in for the vault when the app can't make its folder.
struct NoStorage: VaultBridge {
    private var failure: CoreError { .Failed(code: .io, detail: "the app's folder can't be made") }

    func info() async throws -> VaultInfo { throw failure }
    func setMasterPassword(_: String) async throws { throw failure }
    func unlock(_: String) async throws { throw failure }
    func lock() async {}
    func logins() async throws -> [Login] { throw failure }
    #if DEBUG
        func receiveTestVault() async throws { throw failure }
    #endif
}
