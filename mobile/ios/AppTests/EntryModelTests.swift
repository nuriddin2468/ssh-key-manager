import Foundation
import SshkmCore
import Testing

@testable import SSHKeyManager

@MainActor
struct EntryModelTests {
    private let vault = FakeVault(.unlocked)
    private let session: VaultSession

    init() { session = VaultSession.made(vault) }

    /// Until something is so, for five seconds at most. It looks at every turn
    /// of the main actor, to see what is so for a moment only.
    private func until(_ so: () -> Bool) async -> Bool {
        let end = ContinuousClock.now + .seconds(5)
        while !so() {
            if ContinuousClock.now > end { return false }
            await Task.yield()
        }
        return true
    }

    @Test func aPasswordIsHereOnlyWhileShown() async {
        await vault.has([.made("Mail")])
        let model = EntryModel(id: "Mail", session: session)
        await model.load()
        #expect(model.password == nil)
        model.togglePassword()
        #expect(await until { model.password != nil })
        model.togglePassword()
        #expect(model.password == nil)
        #expect(await model.readPassword() == "password of Mail")
        #expect(model.password == nil, "copying shows nothing")
    }

    @Test func aShownPasswordHidesByItself() async {
        await vault.has([.made("Mail")])
        let model = EntryModel(id: "Mail", session: session, hidesAfter: .milliseconds(50))
        model.togglePassword()
        #expect(await until { model.password != nil })
        #expect(await until { model.password == nil })
        // And can be shown again.
        model.togglePassword()
        #expect(await until { model.password != nil })
    }

    @Test func aHideWinsOverAShowOnItsWay() async {
        await vault.has([.made("Mail")])
        await vault.hold()
        let model = EntryModel(id: "Mail", session: session)
        model.togglePassword()
        while await !vault.waiting { await Task.yield() }
        model.togglePassword()
        await vault.go()
        // The password read is dropped.
        #expect(await model.readPassword() != nil)
        #expect(model.password == nil)
    }

    @Test func anEntryThatIsGoneIsSaid() async {
        let model = EntryModel(id: "Mail", session: session)
        await model.load()
        #expect(model.gone && model.detail == nil && model.problem == nil)
    }

    @Test func itGoesToTheRecycleBinAndBack() async {
        await vault.has([.made("Mail")])
        let model = EntryModel(id: "Mail", session: session)
        #expect(await model.trash())
        await model.load()
        #expect(model.detail?.login.inTrash == true)
        #expect(await model.restore())
        await model.load()
        #expect(model.detail?.login.inTrash == false)

        await vault.fail(.io)
        #expect(await !model.trash())
        #expect(model.problem == .storage)
    }

    /// The screen goes with a lock; there is nothing to say about it.
    @Test func aLockIsNoProblem() async {
        await vault.has([.made("Mail")])
        let model = EntryModel(id: "Mail", session: session)
        await model.load()
        await session.lock()
        #expect(await model.readPassword() == nil)
        #expect(model.problem == nil)
    }

    @Test func aCodeIsFollowedByTheNext() async {
        await vault.has([.made("GitHub", hasOtp: true)])
        await vault.gives([OtpCode(code: "111111", validFor: 0), OtpCode(code: "222222", validFor: 30)])
        let model = EntryModel(id: "GitHub", session: session)
        await model.load()
        let following = Task { await model.followCode() }
        #expect(await until { model.code?.code == "111111" })
        #expect(await until { model.code?.code == "222222" })
        following.cancel()
        await following.value
        #expect(model.code == nil, "it goes with the screen")
    }

    @Test func aSecretThatMakesNoCodesIsSaid() async {
        await vault.has([.made("GitHub", hasOtp: true)])
        let model = EntryModel(id: "GitHub", session: session)
        await model.load()
        await vault.fail(.parse)
        await model.followCode()
        #expect(model.codeUnreadable && model.code == nil)
    }

    @Test func aCodeIsReadInHalvesAndCountsDown() {
        let now = Date(timeIntervalSince1970: 1_000)
        let code = ShownCode(OtpCode(code: "492039", validFor: 12), at: now)
        #expect(code.halves == "492 039")
        #expect(code.period == 30)
        #expect(code.secondsLeft(at: now) == 12)
        #expect(code.secondsLeft(at: now.addingTimeInterval(11.5)) == 1)
        #expect(code.secondsLeft(at: now.addingTimeInterval(60)) == 0)
        #expect(ShownCode(OtpCode(code: "12345678", validFor: 45), at: now).period == 60)
        #expect(ShownCode(OtpCode(code: "1234567", validFor: 45), at: now).halves == "1234 567")
        #expect(ShownCode(OtpCode(code: "12345", validFor: 45), at: now).halves == "12345")
    }
}
