import Foundation
import SshkmCore
import Testing

@testable import SSHKeyManager

/// A vault without the core: what it does is the test's to say.
private actor FakeVault: VaultBridge {
    private var status: VaultStatus
    private var failure: ErrorCode?
    private var listed: [Login] = []
    private(set) var tried: [String] = []
    /// Holds the next unlock until the test lets it go on.
    private var held: CheckedContinuation<Void, Never>?
    private var holds = false
    /// Runs once, when the next `info()` has its answer but hasn't given it.
    private var meanwhile: (@Sendable () async -> Void)?

    init(_ status: VaultStatus) { self.status = status }

    func fail(_ code: ErrorCode?) { failure = code }
    func hold() { holds = true }
    func has(_ logins: [Login]) { listed = logins }
    func beforeAnswering(_ work: @escaping @Sendable () async -> Void) { meanwhile = work }
    var waiting: Bool { held != nil }
    func go() {
        held?.resume()
        held = nil
    }

    private func check() throws {
        if let failure { throw CoreError.Failed(code: failure, detail: "made up") }
    }

    func info() async throws -> VaultInfo {
        try check()
        let info = VaultInfo(status: status, vaultId: nil, hasMasterPassword: true, deviceSlots: [])
        if let work = meanwhile {
            meanwhile = nil
            await work()
        }
        return info
    }
    func setMasterPassword(_ master: String) throws {
        tried.append(master)
        try check()
        status = .unlocked
    }
    func unlock(_ master: String) async throws {
        tried.append(master)
        if holds { await withCheckedContinuation { held = $0 } }
        try check()
        status = .unlocked
    }
    func lock() { if status == .unlocked { status = .locked } }
    func logins() throws -> [Login] {
        guard status == .unlocked else { throw CoreError.Failed(code: .vaultLocked, detail: "made up") }
        return listed
    }
    func receiveTestVault() { status = .received }
}

@MainActor
struct VaultSessionTests {
    private func login(_ title: String, kind: EntryKind = .login, inTrash: Bool = false) -> Login {
        Login(
            id: title, title: title, username: "", url: "", kind: kind, host: nil, keyFingerprint: nil,
            hasPassword: true, hasOtp: false, group: nil, inTrash: inTrash, modified: nil
        )
    }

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
        #expect(session.state == .unlocked([]))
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
        #expect(session.state == .unlocked([]))
    }

    @Test func onlyLoginsOutsideTheBinAreListed() async {
        let vault = FakeVault(.unlocked)
        await vault.has([login("Mail"), login("server", kind: .host), login("Old", inTrash: true)])
        let session = VaultSession(vault: vault)
        await session.refresh()
        #expect(session.state == .unlocked([login("Mail")]))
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
        await vault.has([login("Mail")])
        let session = VaultSession(vault: vault)
        await vault.beforeAnswering { await session.lock() }
        await session.refresh()
        #expect(session.state == .locked)
    }

    @Test func lockingHidesTheLoginsAtOnce() async {
        let vault = FakeVault(.unlocked)
        await vault.has([login("Mail")])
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
        (.permissionDenied, .storage), (.parse, .other),
    ])
    func theCoresErrorsHaveWords(code: ErrorCode, problem: Problem) {
        #expect(Problem(CoreError.Failed(code: code, detail: "")) == problem)
    }
}
