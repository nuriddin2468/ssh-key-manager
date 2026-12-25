import SshkmCore
import Testing

@testable import SSHKeyManager

@MainActor
struct DraftTests {
    private let vault = FakeVault(.unlocked)
    private let session: VaultSession

    init() { session = VaultSession(vault: vault) }

    private func changing(_ login: Login) async -> Draft {
        await vault.has([login])
        return Draft(changing: LoginDetail(login: login, notes: "a note", passwordChanged: nil, created: nil))
    }

    @Test func aNewEntryNeedsATitle() async {
        let draft = Draft()
        #expect(!draft.changed)
        draft.title = "  "
        #expect(await draft.save(in: session) == nil)
        #expect(draft.problem == .emptyTitle)
        // A field that gets the focus writes back what it has.
        draft.title = "  "
        #expect(draft.problem == .emptyTitle)
        draft.title = " Forge "
        #expect(draft.problem == nil)
        #expect(await draft.save(in: session) == "Forge")
        #expect(await vault.saved?.input == LoginInput(title: "Forge"))
    }

    @Test func anEmptyPasswordKeepsTheOldOne() async {
        let draft = await changing(.made("Mail", username: "me"))
        #expect(!draft.changed)
        draft.username = "you"
        #expect(draft.changed)
        #expect(await draft.save(in: session) == "Mail")
        #expect(await vault.saved?.id == "Mail")
        #expect(await vault.saved?.input == LoginInput(title: "Mail", username: "you", notes: "a note"))

        draft.password = "new one"
        _ = await draft.save(in: session)
        #expect(await vault.saved?.input.password == "new one")
    }

    @Test func aSecretIsKeptReplacedOrRemoved() async {
        let draft = await changing(.made("GitHub", hasOtp: true))
        _ = await draft.save(in: session)
        #expect(await vault.saved?.input.otp == nil)

        draft.otpChoice = .replace
        _ = await draft.save(in: session)
        #expect(await vault.saved?.input.otp == nil, "nothing typed changes nothing")
        draft.otp = " JBSW Y3DP "
        _ = await draft.save(in: session)
        #expect(await vault.saved?.input.otp == "JBSW Y3DP")

        draft.otpChoice = .remove
        #expect(draft.otp.isEmpty)
        _ = await draft.save(in: session)
        #expect(await vault.saved?.input.otp == "")
    }

    @Test func aRefusedSecretIsSaidAtItsField() async {
        let draft = Draft()
        draft.title = "Forge"
        await vault.fail(.invalidInput)
        #expect(await draft.save(in: session) == nil)
        #expect(draft.problem == .other, "no secret was typed")
        draft.otp = "not a secret"
        #expect(await draft.save(in: session) == nil)
        #expect(draft.problem == .badOtp)
    }

    /// The vault locks while the draft is being saved: nothing is lost, and
    /// it is saved once the vault is open again.
    @Test func aDraftOutlivesALock() async {
        await session.refresh()
        await vault.hold()
        let draft = Draft()
        draft.title = "Forge"
        draft.password = "typed"
        let save = Task { await draft.save(in: session) }
        while await !vault.waiting { await Task.yield() }
        #expect(draft.saving)
        await session.lock()
        await vault.go()
        #expect(await save.value == nil)
        #expect(!draft.saving && draft.problem == nil && draft.password == "typed")

        #expect(await session.unlock("yes"))
        #expect(await draft.save(in: session) == "Forge")
        #expect(await vault.saved?.input.password == "typed")
    }
}
