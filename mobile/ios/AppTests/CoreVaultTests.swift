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
        let vault = CoreVault(folder: scratch.url)
        #expect(try await vault.info().status == .missing)

        try await vault.receiveTestVault()
        #expect(try await vault.info().status == .received)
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
        let again = CoreVault(folder: scratch.url)
        try await again.unlock("a made-up master password")
        #expect(try await again.logins() == logins)
    }

    @Test func theVaultsFilesAreForTheAppAlone() async throws {
        let scratch = Scratch()
        let vault = CoreVault(folder: scratch.url)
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
