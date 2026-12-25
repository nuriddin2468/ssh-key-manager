import Foundation
import SshkmCore
import Testing

@testable import SSHKeyManager

@MainActor
struct VaultSessionTests {
    @Test func aNewMasterPasswordIsTypedTwice() async {
        let vault = FakeVault(.received)
        let session = VaultSession(vault: vault)
        await session.refresh()
        #expect(session.state == .received)

        #expect(await session.setMasterPassword("", again: "") == false)
        #expect(session.problem == .emptyMaster)
        #expect(await session.setMasterPassword("one", again: "two") == false)
        #expect(session.problem == .mismatch)
        #expect(await vault.tried.isEmpty)

        #expect(await session.setMasterPassword("one", again: "one"))
        #expect(session.problem == nil)
        #expect(session.state == .unlocked(VaultContents()))
    }

    @Test func aWrongPasswordLeavesItLocked() async {
        let vault = FakeVault(.locked)
        let session = VaultSession(vault: vault)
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
        let session = VaultSession(vault: vault)
        await session.refresh()
        #expect(
            session.state
                == .unlocked(VaultContents(logins: [.made("Mail"), .made("Old", inTrash: true)], projects: [work]))
        )
    }

    @Test func aChangeIsInTheListWhenItIsSaved() async throws {
        let vault = FakeVault(.unlocked)
        let session = VaultSession(vault: vault)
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
        let session = VaultSession(vault: vault)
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
        let session = VaultSession(vault: vault)
        await vault.beforeAnswering { await session.lock() }
        await session.refresh()
        #expect(session.state == .locked)
    }

    @Test func lockingHidesTheLoginsAtOnce() async {
        let vault = FakeVault(.unlocked)
        await vault.has([.made("Mail")])
        let session = VaultSession(vault: vault)
        await session.refresh()
        session.lockInBackground()
        #expect(session.state == .locked)
    }

    @Test func filesThatCantBeReadAreSaid() async {
        let vault = FakeVault(.locked)
        await vault.fail(.io)
        let session = VaultSession(vault: vault)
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
