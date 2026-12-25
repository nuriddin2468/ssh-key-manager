import SshkmCore
import Testing

@testable import SSHKeyManager

@MainActor
struct DraftTests {
    private let vault = FakeVault(.unlocked)
    private let session: VaultSession

    init() { session = VaultSession.made(vault) }

    private func changing(_ login: Login) async -> Draft {
        let detail = LoginDetail.made(login, notes: "a note")
        await vault.syncs(detail)
        return Draft(changing: detail)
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

    // A sync changes the entry while its form is open.

    /// The entry as another device has it now.
    private func synced(_ login: Login, notes: String = "a note", password: UInt64 = 1, otp: UInt64 = 1) async {
        await vault.syncs(.made(login, notes: notes, password: password, otp: otp))
    }

    @Test func whatOnlyASyncChangedIsTakenOver() async {
        let draft = await changing(.made("Mail", username: "me", url: "old.example"))
        draft.username = "you"
        await synced(.made("Mail", username: "me", url: "new.example"), notes: "a longer note", password: 2)
        #expect(await draft.save(in: session) == "Mail")
        #expect(draft.clashes.isEmpty)
        #expect(
            await vault.saved?.input
                == LoginInput(title: "Mail", username: "you", url: "new.example", notes: "a longer note")
        )
    }

    @Test func whatBothChangedIsTheUsersToChoose() async {
        let draft = await changing(.made("Mail", username: "me"))
        draft.username = "mine"
        draft.password = "typed"
        await synced(.made("Mail", username: "theirs"), notes: "their note", password: 2)
        #expect(await draft.save(in: session) == nil)
        #expect(draft.clashes == [.username, .password] && draft.problem == nil)
        #expect(await vault.saved == nil)
        // What was typed is still there, with the rest as the sync left it.
        #expect(draft.username == "mine" && draft.password == "typed" && draft.notes == "their note")

        draft.goOn()
        #expect(await draft.save(in: session) == "Mail")
        #expect(
            await vault.saved?.input
                == LoginInput(title: "Mail", username: "mine", notes: "their note", password: "typed")
        )
    }

    @Test func theOtherVersionCanBeTaken() async {
        let draft = await changing(.made("Mail", username: "me"))
        draft.username = "mine"
        draft.password = "typed"
        draft.notes = "my note"
        await synced(.made("Mail", username: "theirs"), password: 2)
        #expect(await draft.save(in: session) == nil)
        draft.takeTheirs()
        #expect(draft.clashes.isEmpty && draft.username == "theirs" && draft.password.isEmpty)
        #expect(draft.changed, "the note is still to be saved")
        #expect(await draft.save(in: session) == "Mail")
        #expect(await vault.saved?.input == LoginInput(title: "Mail", username: "theirs", notes: "my note"))
    }

    @Test func aSecretAddedOnBothIsTheUsersToChoose() async {
        let draft = await changing(.made("GitHub"))
        draft.otp = "JBSWY3DP"
        await synced(.made("GitHub", hasOtp: true))
        #expect(await draft.save(in: session) == nil)
        #expect(draft.clashes == [.otp] && draft.otpChoice == .replace)
        draft.goOn()
        #expect(await draft.save(in: session) == "GitHub")
        #expect(await vault.saved?.input.otp == "JBSWY3DP")
    }

    /// The entry has a secret before and after: only its mark is another.
    @Test(arguments: [Draft.OtpChoice.replace, .remove])
    func aSecretReplacedOnBothIsTheUsersToChoose(_ choice: Draft.OtpChoice) async {
        let draft = await changing(.made("GitHub", hasOtp: true))
        draft.otpChoice = choice
        if choice == .replace { draft.otp = "JBSWY3DP" }
        await synced(.made("GitHub", hasOtp: true), otp: 2)
        #expect(await draft.save(in: session) == nil)
        #expect(draft.clashes == [.otp])
        #expect(await vault.saved == nil)
        draft.takeTheirs()
        #expect(draft.otpChoice == .keep && draft.otp.isEmpty)
        #expect(await draft.save(in: session) == "GitHub")
        #expect(await vault.saved?.input.otp == nil)
    }

    @Test func aSecretRemovedOnBothIsNoQuestion() async {
        let draft = await changing(.made("GitHub", hasOtp: true))
        draft.otpChoice = .remove
        await synced(.made("GitHub"))
        #expect(await draft.save(in: session) == "GitHub")
        #expect(await vault.saved?.input.otp == nil)
    }

    /// A sync changed the notes only: what is typed for the secrets goes in.
    @Test func secretsNobodyElseChangedAreNoQuestion() async {
        let draft = await changing(.made("GitHub", hasOtp: true))
        draft.otpChoice = .replace
        draft.otp = "JBSWY3DP"
        draft.password = "typed"
        await synced(.made("GitHub", hasOtp: true), notes: "their note")
        #expect(await draft.save(in: session) == "GitHub")
        #expect(await vault.saved?.input.otp == "JBSWY3DP")
    }

    @Test func anEntryASyncPutInTheBinComesBackOnlyIfTheUserSaysSo() async {
        let draft = await changing(.made("Mail"))
        draft.username = "me"
        await synced(.made("Mail", inTrash: true))
        #expect(await draft.save(in: session) == nil)
        #expect(draft.clashes == [.bin])
        #expect(await vault.isInTrash("Mail"))
        draft.goOn()
        #expect(await draft.save(in: session) == "Mail")
        #expect(await vault.saved?.input.username == "me")
        #expect(await !vault.isInTrash("Mail"))
    }

    /// The form said that saving brings it back, whatever the user did next.
    @Test func anEntryInTheBinComesBackWhenItIsSavedLater() async {
        for takes in [true, false] {
            let draft = await changing(.made("Mail"))
            draft.username = "me"
            await synced(.made("Mail", inTrash: true))
            #expect(await draft.save(in: session) == nil)
            if takes { draft.takeTheirs() } else { draft.goOn() }
            draft.notes = "a longer note"
            #expect(await vault.isInTrash("Mail"))
            // The next sync has nothing to say of the bin.
            await synced(.made("Mail", inTrash: true), notes: "their note")
            #expect(await draft.save(in: session) == nil)
            #expect(draft.clashes == [.notes])
            draft.goOn()
            #expect(await draft.save(in: session) == "Mail")
            #expect(await !vault.isInTrash("Mail"))
        }
    }

    @Test func anEntryOpenedInTheBinStaysThere() async {
        let draft = await changing(.made("Mail", inTrash: true))
        draft.username = "me"
        #expect(await draft.save(in: session) == "Mail")
        #expect(await vault.isInTrash("Mail"))
    }

    @Test func anEntryASyncDeletedIsGone() async {
        let draft = await changing(.made("Mail"))
        draft.username = "me"
        await vault.has([])
        #expect(await draft.save(in: session) == nil)
        #expect(draft.problem == .gone && draft.username == "me")
    }

    /// The vault's file changed on the disk, not the entry.
    @Test func aConflictOverTheFileIsSaid() async {
        let draft = await changing(.made("Mail"))
        draft.username = "me"
        await vault.refusesToSave()
        #expect(await draft.save(in: session) == nil)
        #expect(draft.problem == .conflict && draft.clashes.isEmpty)
    }
}
