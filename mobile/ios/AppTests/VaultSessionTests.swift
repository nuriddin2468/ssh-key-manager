import Foundation
import SshkmCore
import Testing

@testable import SSHKeyManager

@MainActor
struct VaultSessionTests {
    @Test func aNewMasterPasswordIsTypedTwice() async {
        let vault = FakeVault(.received)
        let session = VaultSession.made(vault)
        await session.refresh()
        #expect(session.state == .received(.made()))

        #expect(await session.setMasterPassword("", again: "") == false)
        #expect(session.problem == .emptyMaster)
        #expect(await session.setMasterPassword("one", again: "two") == false)
        #expect(session.problem == .mismatch)
        #expect(await vault.tried.isEmpty)

        #expect(await session.setMasterPassword("one", again: "one"))
        #expect(session.problem == nil)
        #expect(session.state == .unlocked(VaultContents()))
    }

    @Test func aVaultThatIsntTheUsersGoes() async {
        let vault = FakeVault(.received)
        let session = VaultSession.made(vault)
        await session.refresh()
        await session.discardReceived()
        #expect(session.state == .missing)
        #expect(await vault.received() == nil)
    }

    @Test func aWrongPasswordLeavesItLocked() async {
        let vault = FakeVault(.locked)
        let session = VaultSession.made(vault)
        await session.refresh()
        await vault.fail(.wrongPassphrase)
        #expect(await session.unlock("no") == false)
        #expect(session.problem == .wrongMaster)
        #expect(session.state == .locked)
        #expect(!session.busy)

        await vault.fail(nil)
        #expect(await session.unlock("yes"))
        #expect(session.problem == nil)
        #expect(session.state == .unlocked(VaultContents()))
    }

    @Test func anOpenVaultHasItsEntriesAndProjects() async {
        let vault = FakeVault(.unlocked)
        let work = ProjectLabel(id: "w", name: "Work", color: .teal, logins: ["Mail"])
        await vault.has([.made("Mail"), .made("Old", inTrash: true)], projects: [work])
        let session = VaultSession.made(vault)
        await session.refresh()
        #expect(
            session.state
                == .unlocked(VaultContents(logins: [.made("Mail"), .made("Old", inTrash: true)], projects: [work]))
        )
    }

    @Test func aChangeIsInTheListWhenItIsSaved() async throws {
        let vault = FakeVault(.unlocked)
        let session = VaultSession.made(vault)
        await session.refresh()
        _ = try await session.change { try await $0.addLogin(LoginInput(title: "Forge")) }
        #expect(session.state == .unlocked(VaultContents(logins: [.made("Forge")])))
        #expect(session.changes == 1)

        await vault.fail(.conflict)
        await #expect(throws: CoreError.self) { try await session.change { try await $0.trashLogin("Forge") } }
        #expect(session.changes == 1)
    }

    /// The app leaves the screen while the vault is still opening.
    @Test func leavingTheScreenWinsOverAnUnlockGoingOn() async {
        let vault = FakeVault(.locked)
        await vault.hold()
        let session = VaultSession.made(vault)
        await session.refresh()
        let unlock = Task { await session.unlock("yes") }
        while await !vault.waiting { await Task.yield() }
        await session.lock()
        await vault.go()
        _ = await unlock.value
        #expect(session.state == .locked)
    }

    /// The app leaves the screen after the vault said it is open and before
    /// its logins are read.
    @Test func aLockWhileTheLoginsAreReadIsNoFailure() async {
        let vault = FakeVault(.unlocked)
        await vault.has([.made("Mail")])
        let session = VaultSession.made(vault)
        await vault.beforeAnswering { await session.lock() }
        await session.refresh()
        #expect(session.state == .locked)
    }

    @Test func lockingHidesTheLoginsAtOnce() async {
        let vault = FakeVault(.unlocked)
        await vault.has([.made("Mail")])
        let session = VaultSession.made(vault)
        await session.refresh()
        session.lockInBackground()
        #expect(session.state == .locked)
    }

    @Test func filesThatCantBeReadAreSaid() async {
        let vault = FakeVault(.locked)
        await vault.fail(.io)
        let session = VaultSession.made(vault)
        await session.refresh()
        #expect(session.state == .failed(.storage))
    }

    @Test(arguments: [
        (ErrorCode.wrongPassphrase, Problem.wrongMaster), (.tooManyAttempts, .tooManyAttempts),
        (.conflict, .conflict), (.keysMismatch, .keysMismatch), (.io, .storage),
        (.permissionDenied, .storage), (.notFound, .gone), (.parse, .other),
    ])
    func theCoresErrorsHaveWords(code: ErrorCode, problem: Problem) {
        #expect(Problem(CoreError.Failed(code: code, detail: "")) == problem)
    }
}

/// When the vault locks by itself, and when Face ID opens it by itself.
@MainActor
struct LockingTests {
    private let vault = FakeVault(.locked)
    private let clock = FakeClock()

    /// Open, with Face ID on.
    private func opened(_ lockAfter: LockAfter = .minute1) async -> VaultSession {
        let session = VaultSession.made(vault, clock: clock, lockAfter: lockAfter)
        await session.refresh()
        #expect(await session.unlock("yes"))
        #expect(await session.setDeviceUnlock(true) == nil)
        return session
    }

    @Test(arguments: LockAfter.allCases)
    func itLocksOnceNobodyUsedItForAsLongAsChosen(lockAfter: LockAfter) async {
        let session = await opened(lockAfter)
        clock.passes(TimeInterval(lockAfter.rawValue) - 1)
        #expect(await session.lockIfIdle() == 1)
        #expect(session.state == .unlocked(VaultContents()))
        session.used()
        clock.passes(TimeInterval(lockAfter.rawValue) - 1)
        _ = await session.lockIfIdle()
        #expect(session.state == .unlocked(VaultContents()))
        #expect(session.idles == 0)

        clock.passes(1)
        _ = await session.lockIfIdle()
        #expect(session.state == .locked)
        #expect(session.idles == 1)
        #expect(try! await vault.info().status == .locked)
    }

    @Test func openingTheVaultIsUse() async {
        let session = await opened()
        await session.lock()
        clock.passes(3600)
        await session.unlockWithDevice()
        _ = await session.lockIfIdle()
        #expect(session.state == .unlocked(VaultContents()))
    }

    @Test func comingBackOpensItWithFaceID() async {
        let session = await opened()
        session.lockInBackground()
        #expect(session.state == .locked)
        await session.unlockOnReturn()
        #expect(session.state == .unlocked(VaultContents()))
    }

    /// Cancelled, it isn't asked again until the app is left and come back to.
    @Test func faceIDIsAskedOncePerReturn() async {
        let keys = FakeKeys()
        let session = VaultSession.made(vault, keys: keys, clock: clock)
        #expect(await session.unlock("yes"))
        #expect(await session.setDeviceUnlock(true) == nil)
        session.lockInBackground()
        keys.state.withLock {
            $0.refusal = .cancelled
            $0.asked = 0
        }
        // iOS makes the app active again after its own question.
        await session.unlockOnReturn()
        await session.unlockOnReturn()
        #expect(keys.state.withLock { $0.asked } == 1)
        session.lockInBackground()
        await session.unlockOnReturn()
        #expect(keys.state.withLock { $0.asked } == 2)
    }

    @Test func lockedByTheUserOrLeftUnusedItStaysLocked() async {
        let session = await opened()
        await session.lock()
        await session.unlockOnReturn()
        #expect(session.state == .locked)

        await session.unlockWithDevice()
        clock.passes(60)
        _ = await session.lockIfIdle()
        await session.unlockOnReturn()
        #expect(session.state == .locked)
    }

    /// The app leaves the screen while Face ID still opens the vault.
    @Test func leavingTheScreenWinsOverFaceID() async {
        let session = await opened()
        await session.lock()
        await vault.hold()
        let unlock = Task { await session.unlockWithDevice() }
        while await !vault.waiting { await Task.yield() }
        session.lockInBackground()
        await vault.go()
        _ = await unlock.value
        #expect(session.state == .locked)
    }

    @Test func whatHappensToTheVaultIsTold() async throws {
        let session = VaultSession.made(FakeVault(.unlocked))
        var told: [VaultSession.Event] = []
        session.tell = { told.append($0) }
        await session.refresh()
        #expect(told == [.opened, .read])
        // Read again, it is as open as before.
        await session.refresh()
        await session.synced()
        #expect(told == [.opened, .read, .read, .read])
        told = []
        try await session.change { _ in }
        await session.lock()
        #expect(told == [.read, .changed, .locked])
    }

    @Test func aVaultThatIsntThereIsTold() async {
        let session = VaultSession.made(FakeVault(.missing))
        var told: [VaultSession.Event] = []
        session.tell = { told.append($0) }
        await session.refresh()
        #expect(told == [.missing])
    }
}
