import Foundation
import SshkmCore

/// What the app asks of the core's vault; the tests have one of their own.
protocol VaultBridge: Sendable {
    func info() async throws -> VaultInfo
    /// Makes a vault and gives its recovery key.
    func create(_ master: String) async throws -> String
    func isRecoveryKeyUnsaved() async throws -> Bool
    func unsavedRecoveryKey() async throws -> String?
    func recoveryKeySaved() async throws
    func recover(_ recoveryKey: String, _ master: String) async throws
    /// What the vault that came holds, while it waits for a master password.
    func received() async throws -> ReceivedVault?
    func discardReceived() async
    func setMasterPassword(_ master: String) async throws
    func unlock(_ master: String) async throws
    func unlockWithDevice(_ slot: String, _ key: Data) async throws
    /// Whether this opens the vault, which is open already.
    func verifyMasterPassword(_ master: String) async throws
    func verifyDeviceUnlock(_ slot: String, _ key: Data) async throws
    func enableDeviceUnlock() async throws -> DeviceUnlockKey
    func disableDeviceUnlock(_ slot: String) async throws
    func lock() async

    func logins() async throws -> [Login]
    func projects() async throws -> [ProjectLabel]
    func login(_ id: String) async throws -> LoginDetail
    func password(_ id: String) async throws -> String
    func otpCode(_ id: String) async throws -> OtpCode
    func addLogin(_ input: LoginInput) async throws -> String
    /// Changes the entry the user saw as `seen`. A conflict, and nothing
    /// changes, if it is another by now: a sync may have changed it.
    /// `restores`: takes it out of the recycle bin too.
    func updateLogin(_ seen: LoginDetail, _ input: LoginInput, restores: Bool) async throws
    func trashLogin(_ id: String) async throws
    func restoreLogin(_ id: String) async throws
    /// What iOS may offer by itself.
    func fillIdentities() async throws -> [FillIdentity]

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

    init(_ vault: PhoneVault) {
        self.vault = vault
    }

    func info() throws -> VaultInfo { try vault.info() }
    func create(_ master: String) throws -> String { try vault.create(master: master) }
    func isRecoveryKeyUnsaved() throws -> Bool { try vault.isRecoveryKeyUnsaved() }
    func unsavedRecoveryKey() throws -> String? { try vault.unsavedRecoveryKey() }
    func recoveryKeySaved() throws { try vault.recoveryKeySaved() }
    func recover(_ recoveryKey: String, _ master: String) throws {
        try vault.recover(recoveryKey: recoveryKey, newMaster: master)
    }
    func received() -> ReceivedVault? { vault.received() }
    func discardReceived() { vault.discardReceived() }
    func setMasterPassword(_ master: String) throws { try vault.setMasterPassword(master: master) }
    func unlock(_ master: String) throws { try vault.unlock(master: master) }
    func unlockWithDevice(_ slot: String, _ key: Data) throws { try vault.unlockWithDevice(slotId: slot, key: key) }
    func verifyMasterPassword(_ master: String) throws { try vault.verifyMasterPassword(master: master) }
    func verifyDeviceUnlock(_ slot: String, _ key: Data) throws {
        try vault.verifyDeviceUnlock(slotId: slot, key: key)
    }
    func enableDeviceUnlock() throws -> DeviceUnlockKey { try vault.enableDeviceUnlock() }
    func disableDeviceUnlock(_ slot: String) throws { try vault.disableDeviceUnlock(slotId: slot) }
    func lock() { vault.lock() }

    func logins() throws -> [Login] { try vault.logins() }
    func projects() throws -> [ProjectLabel] { try vault.projects() }
    func login(_ id: String) throws -> LoginDetail { try vault.login(id: id) }
    func password(_ id: String) throws -> String { try vault.password(id: id) }
    func otpCode(_ id: String) throws -> OtpCode { try vault.otpCode(id: id) }
    func addLogin(_ input: LoginInput) throws -> String { try vault.addLogin(input: input) }
    func updateLogin(_ seen: LoginDetail, _ input: LoginInput, restores: Bool) throws {
        try vault.updateSeenLogin(id: seen.login.id, seen: seen, input: input, restore: restores)
    }
    func trashLogin(_ id: String) throws { try vault.trashLogin(id: id) }
    func restoreLogin(_ id: String) throws { try vault.restoreLogin(id: id) }
    func fillIdentities() throws -> [FillIdentity] { try vault.autofillIdentities() }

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
    func create(_: String) async throws -> String { throw failure }
    func isRecoveryKeyUnsaved() async throws -> Bool { throw failure }
    func unsavedRecoveryKey() async throws -> String? { throw failure }
    func recoveryKeySaved() async throws { throw failure }
    func recover(_: String, _: String) async throws { throw failure }
    func received() async throws -> ReceivedVault? { throw failure }
    func discardReceived() async {}
    func setMasterPassword(_: String) async throws { throw failure }
    func unlock(_: String) async throws { throw failure }
    func unlockWithDevice(_: String, _: Data) async throws { throw failure }
    func verifyMasterPassword(_: String) async throws { throw failure }
    func verifyDeviceUnlock(_: String, _: Data) async throws { throw failure }
    func enableDeviceUnlock() async throws -> DeviceUnlockKey { throw failure }
    func disableDeviceUnlock(_: String) async throws { throw failure }
    func lock() async {}

    func logins() async throws -> [Login] { throw failure }
    func projects() async throws -> [ProjectLabel] { throw failure }
    func login(_: String) async throws -> LoginDetail { throw failure }
    func password(_: String) async throws -> String { throw failure }
    func otpCode(_: String) async throws -> OtpCode { throw failure }
    func addLogin(_: LoginInput) async throws -> String { throw failure }
    func updateLogin(_: LoginDetail, _: LoginInput, restores _: Bool) async throws { throw failure }
    func trashLogin(_: String) async throws { throw failure }
    func restoreLogin(_: String) async throws { throw failure }
    func fillIdentities() async throws -> [FillIdentity] { throw failure }

    #if DEBUG
        func receiveTestVault() async throws { throw failure }
    #endif
}
