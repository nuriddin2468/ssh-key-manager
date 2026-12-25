import Foundation
import SshkmCore
import Testing

@testable import SSHKeyManager

/// The real core in the app's process: the vault's whole way on this device.
struct CoreVaultTests {
    /// A folder of the test's own, gone when it ends.
    private final class Scratch {
        let url = FileManager.default.temporaryDirectory.appending(path: "vault-\(UUID().uuidString)")
        deinit { try? FileManager.default.removeItem(at: url) }
    }

    @Test func theCoreIsTheAppsVersion() {
        #expect(coreVersion() == Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String)
    }

    @Test func aVaultIsMadeLockedAndOpened() async throws {
        let scratch = Scratch()
        let vault = CoreVault(PhoneVault(folder: scratch.url.path))
        #expect(try await vault.info().status == .missing)

        try await vault.receiveTestVault()
        #expect(try await vault.info().status == .received)
        #expect(await vault.received().map { $0.from == nil && $0.logins > 0 } == true)
        #expect(!FileManager.default.fileExists(atPath: scratch.url.path), "nothing is kept before the password")

        try await vault.setMasterPassword("a made-up master password")
        #expect(try await vault.info().status == .unlocked)
        let logins = try await vault.logins()
        #expect(logins.contains { $0.title == "GitHub" })

        await vault.lock()
        #expect(try await vault.info().status == .locked)
        await #expect(throws: CoreError.self) { try await vault.logins() }

        let wrong = await #expect(throws: CoreError.self) { try await vault.unlock("another one") }
        guard case .Failed(.wrongPassphrase, _)? = wrong else {
            Issue.record("not a wrong password: \(String(describing: wrong))")
            return
        }

        // As after the app starts again: from the files alone.
        let again = CoreVault(PhoneVault(folder: scratch.url.path))
        try await again.unlock("a made-up master password")
        #expect(try await again.logins() == logins)
    }

    @Test func aVaultOfItsOwnOpensWithItsRecoveryKeyToo() async throws {
        let scratch = Scratch()
        let vault = CoreVault(PhoneVault(folder: scratch.url.path))
        let key = try await vault.create("a made-up master password")
        #expect(key.split(separator: "-").count == 13)
        #expect(try await vault.info().status == .unlocked)
        #expect(try await vault.logins().isEmpty)
        #expect(try await vault.unsavedRecoveryKey() == key)
        _ = try await vault.addLogin(LoginInput(title: "Forge"))
        let slot = try await vault.enableDeviceUnlock()
        for name in ["vault.kdbx", "vault.keys", "recovery-key-unsaved"] {
            let path = scratch.url.appending(path: name).path
            let mode = try FileManager.default.attributesOfItem(atPath: path)[.posixPermissions] as? Int
            #expect(mode == 0o600, "\(name)")
        }

        await vault.lock()
        let wrong = await #expect(throws: CoreError.self) { try await vault.recover("not the key", "a new one") }
        #expect(wrong.map(Problem.init) == .wrongMaster)
        // As typed from paper.
        try await vault.recover(key.lowercased().replacing("-", with: " "), "a new one")
        #expect(try await !vault.isRecoveryKeyUnsaved())
        #expect(try await vault.logins().map(\.title) == ["Forge"])
        await vault.lock()
        // The phone's Face ID stays, and only the master password is another.
        try await vault.unlockWithDevice(slot.slotId, slot.key)
        await vault.lock()
        try await vault.unlock("a new one")

        let second = await #expect(throws: CoreError.self) { try await vault.create("another vault") }
        guard case .Failed(.alreadyExists, _)? = second else {
            Issue.record("a second vault: \(String(describing: second))")
            return
        }
    }

    /// What Face ID opens: a slot whose key only the Keychain has.
    @Test func aDeviceSlotOpensTheVaultUntilItIsRemoved() async throws {
        let scratch = Scratch()
        let vault = CoreVault(PhoneVault(folder: scratch.url.path))
        try await vault.receiveTestVault()
        try await vault.setMasterPassword("a made-up master password")
        let slot = try await vault.enableDeviceUnlock()
        #expect(slot.key.count == 32)
        #expect(try await vault.info().deviceSlots == [slot.slotId])

        await vault.lock()
        let wrong = await #expect(throws: CoreError.self) {
            try await vault.unlockWithDevice(slot.slotId, Data(repeating: 0, count: 32))
        }
        #expect(wrong.map(Problem.init) == .wrongMaster)
        try await vault.unlockWithDevice(slot.slotId, slot.key)
        #expect(try await vault.info().status == .unlocked)

        try await vault.disableDeviceUnlock(slot.slotId)
        await vault.lock()
        let gone = await #expect(throws: CoreError.self) { try await vault.unlockWithDevice(slot.slotId, slot.key) }
        #expect(gone.map(Problem.init) == .gone)
    }

    @Test func anEntryIsAddedChangedAndRestored() async throws {
        let scratch = Scratch()
        let vault = CoreVault(PhoneVault(folder: scratch.url.path))
        try await vault.receiveTestVault()
        try await vault.setMasterPassword("a made-up master password")

        let id = try await vault.addLogin(
            LoginInput(title: "Forge", username: "octo", password: "first", otp: "JBSWY3DPEHPK3PXP")
        )
        #expect(try await vault.password(id) == "first")
        let otp = try await vault.otpCode(id)
        #expect(otp.code.count == 6 && (1...30).contains(otp.validFor))

        // No password and no secret given: both stay.
        let first = try await vault.login(id)
        try await vault.updateLogin(first, LoginInput(title: "Forge 2", username: "octo"), restores: false)
        let detail = try await vault.login(id)
        #expect(detail.login.title == "Forge 2" && detail.login.hasOtp)
        #expect(try await vault.password(id) == "first")
        // The date the entry's screen shows.
        let changed = try #require(detail.passwordChanged)
        #expect(abs(try Date(changed, strategy: .iso8601).timeIntervalSinceNow) < 60)

        let refused = await #expect(throws: CoreError.self) {
            try await vault.updateLogin(detail, LoginInput(title: "Forge 2", otp: "not a secret!"), restores: false)
        }
        guard case .Failed(.invalidInput, _)? = refused else {
            Issue.record("not refused as input: \(String(describing: refused))")
            return
        }

        // On what is no longer there, nothing is written.
        let late = await #expect(throws: CoreError.self) {
            try await vault.updateLogin(first, LoginInput(title: "Forge", username: "late"), restores: false)
        }
        #expect(late.map(Problem.init) == .conflict)
        #expect(try await vault.login(id) == detail)

        try await vault.updateLogin(detail, LoginInput(title: "Forge 2", otp: ""), restores: false)
        #expect(try await !vault.login(id).login.hasOtp)

        try await vault.trashLogin(id)
        #expect(try await vault.login(id).login.inTrash)
        try await vault.restoreLogin(id)
        #expect(try await !vault.login(id).login.inTrash)
    }

    @Test func theVaultsFilesAreForTheAppAlone() async throws {
        let scratch = Scratch()
        let vault = CoreVault(PhoneVault(folder: scratch.url.path))
        try await vault.receiveTestVault()
        try await vault.setMasterPassword("a made-up master password")
        for name in ["vault.kdbx", "vault.keys"] {
            let path = scratch.url.appending(path: name).path
            let mode = try FileManager.default.attributesOfItem(atPath: path)[.posixPermissions] as? Int
            #expect(mode == 0o600, "\(name)")
        }
    }

    @Test func aStrongPasswordScoresMoreThanAWeakOne() {
        #expect(Strength.of("") == 0)
        #expect(Strength.of("password") < 2)
        #expect(Strength.of("orbit-velvet-cactus-93-lantern") == 4)
    }
}
