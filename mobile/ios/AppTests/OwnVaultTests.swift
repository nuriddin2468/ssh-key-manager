import Foundation
import SshkmCore
import Testing

@testable import SSHKeyManager

/// A vault made on this iPhone, and its recovery key.
@MainActor
struct OwnVaultTests {
    private let vault = FakeVault(.missing)
    private let clock = FakeClock()

    /// The app as it starts.
    private func started() async -> VaultSession {
        let session = VaultSession.made(vault, clock: clock)
        await session.refresh()
        return session
    }

    @Test func aVaultMadeHereShowsItsRecoveryKeyFirst() async {
        let session = await started()
        #expect(session.state == .missing)
        #expect(await session.create("", again: "") == false)
        #expect(session.problem == .emptyMaster)
        #expect(await session.create("one", again: "two") == false)
        #expect(session.problem == .mismatch)
        #expect(await vault.tried.isEmpty)

        #expect(await session.create("one", again: "one"))
        #expect(session.state == .unlocked(VaultContents()))
        #expect(session.recoveryKey == FakeVault.recoveryKey)

        await session.hideRecoveryKey(saved: true)
        #expect(session.recoveryKey == nil)
        #expect(!session.isKeyUnsaved)
        #expect(await !vault.unsaved)
        // The master password was just typed.
        #expect(session.device.offered)
    }

    @Test func aFailureMakesNoneAndShowsNoKey() async {
        let session = await started()
        await vault.fail(.io)
        #expect(await session.create("one", again: "one") == false)
        #expect(session.problem == .storage)
        #expect(session.recoveryKey == nil)
        #expect(session.state == .missing)
    }

    @Test func aKeyPutOffIsRemindedOfUntilItIsSaved() async {
        let session = await started()
        #expect(await session.create("one", again: "one"))
        await session.hideRecoveryKey(saved: false)
        #expect(session.recoveryKey == nil)
        #expect(session.isKeyUnsaved)

        let again = await started()
        await again.lock()
        #expect(await again.unlock("one"))
        #expect(again.isKeyUnsaved)
        #expect(again.recoveryKey == nil, "only when the user asks")
        #expect(await again.showRecoveryKey() == nil)
        #expect(again.recoveryKey == FakeVault.recoveryKey)
        await again.hideRecoveryKey(saved: true)
        await again.lock()
        #expect(await again.unlock("one"))
        #expect(!again.isKeyUnsaved)
    }

    @Test func aLockTakesTheKeyOffTheScreen() async {
        let session = await started()
        #expect(await session.create("one", again: "one"))
        session.lockInBackground()
        #expect(session.recoveryKey == nil)
        #expect(session.state == .locked)
        #expect(await session.unlock("one"))
        #expect(session.isKeyUnsaved)
    }

    /// The app leaves the screen while the vault is still being made, or the
    /// key fetched.
    @Test func noKeyComesUpAfterALock() async {
        let session = await started()
        await vault.hold()
        let making = Task { await session.create("one", again: "one") }
        while await !vault.waiting { await Task.yield() }
        session.lockInBackground()
        await vault.go()
        _ = await making.value
        #expect(session.state == .locked)
        #expect(session.recoveryKey == nil)

        #expect(await session.unlock("one"))
        await vault.hold()
        let showing = Task { await session.showRecoveryKey() }
        while await !vault.waiting { await Task.yield() }
        let locking = Task { await session.lock() }
        while session.state != .locked { await Task.yield() }
        await vault.go()
        _ = await showing.value
        await locking.value
        #expect(session.recoveryKey == nil)
    }

    /// Writing it down takes longer than the vault stays open otherwise.
    @Test func theKeyStaysLongEnoughToWriteItDown() async {
        let session = await started()
        #expect(await session.create("one", again: "one"))
        clock.passes(240)
        #expect(await session.lockIfIdle() == 60)
        #expect(session.recoveryKey != nil)
        clock.passes(60)
        _ = await session.lockIfIdle()
        #expect(session.state == .locked)
        #expect(session.recoveryKey == nil)

        #expect(await session.unlock("one"))
        clock.passes(60)
        _ = await session.lockIfIdle()
        #expect(session.state == .locked)
    }

    @Test func theRecoveryKeyOpensTheVaultAndSetsANewMasterPassword() async {
        let session = await started()
        #expect(await session.create("one", again: "one"))
        await session.lock()

        #expect(await session.recover(" ", "new", again: "new") == false)
        #expect(session.problem == .emptyRecoveryKey)
        #expect(await session.recover("AAAA", "new", again: "other") == false)
        #expect(session.problem == .mismatch)
        #expect(await session.recover("AAAA", "new", again: "new") == false)
        #expect(session.problem == .wrongRecoveryKey)
        #expect(session.state == .locked)

        #expect(await session.recover(FakeVault.recoveryKey, "new", again: "new"))
        #expect(session.problem == nil)
        #expect(session.state == .unlocked(VaultContents()))
        #expect(!session.isKeyUnsaved, "who types it has it")
        #expect(await vault.tried == ["one", "new"])
    }

    @Test func aVaultWithoutAMasterPasswordAsksForTheRecoveryKey() async {
        let session = await started()
        #expect(await session.create("one", again: "one"))
        await session.lock()
        #expect(!session.recoveryOnly)
        await vault.losesMaster()
        let again = await started()
        #expect(again.recoveryOnly)
        #expect(await again.recover(FakeVault.recoveryKey, "new", again: "new"))
        await again.lock()
        #expect(!again.recoveryOnly)
    }

    @Test func theKeyBreaksIntoLinesAndIsReadOutByCharacters() {
        #expect(RecoveryKeyScreen.lines("AB12-CD34") == "AB12-\u{200B}CD34")
        #expect(RecoveryKeyScreen.spoken("AB12-CD34") == "A B 1 2, C D 3 4")
    }
}
