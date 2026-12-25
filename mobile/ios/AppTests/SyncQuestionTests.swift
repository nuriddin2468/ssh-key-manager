import Foundation
import SshkmCore
import Synchronization
import Testing

@testable import SSHKeyManager

/// What a sync asks the user, and what comes of it where they don't answer.
extension DevicesModelTests {
    /// What the core heard back.
    private final class Heard: Sendable {
        let choices = Mutex<[SyncChoices?]>([])
        let allowed = Mutex<[Bool]>([])
    }

    private nonisolated static let review = SyncReview.made {
        $0.hostConflicts = [HostConflict(host: "web", deletedHere: false, deletedThere: true)]
        $0.riskyHosts = [RiskyHost(host: "jump", lines: ["ProxyCommand nc %h %p"])]
    }
    private static let nothing = ReviewChoices().made

    /// A laptop that asks all it can.
    private func asking(_ heard: Heard) -> FakeDevices {
        FakeDevices(Self.both) { device, ui in
            ui.started(peer: "Laptop", incoming: false)
            let choices = ui.decide(peer: "Laptop", review: Self.review)
            heard.choices.withLock { $0.append(choices) }
            guard choices != nil else { return .failed(peer: "Laptop", reason: .cancelled) }
            for allowed in [
                ui.allowRiskyHosts(peer: "Laptop", hosts: Self.review.riskyHosts),
                ui.allowRiskyVariables(peer: "Laptop", environments: []),
            ] { heard.allowed.withLock { $0.append(allowed) } }
            return .synced(peer: "Laptop", report: .made(), peerKey: device.key)
        }
    }

    private func question(_ model: DevicesModel) -> SyncQuestion? {
        if case .asking(let question) = model.sync { question } else { nil }
    }

    @Test func theUserDecides() async throws {
        let heard = Heard()
        let model = model(asking(heard))
        let screen = await shown(model)
        model.sync(with: "Laptop")
        await until("the review") { question(model) != nil }
        #expect(question(model)?.what == .review(Self.review) && question(model)?.peer == "Laptop")
        #expect(model.sync.isRunning)
        #expect(await model.value("Mail", "s:Password", theirs: true) == "Mail s:Password there")
        var choices = ReviewChoices()
        choices.hosts["web"] = .theirs
        choices.riskyHosts["jump"] = true
        model.reply(.choices(choices.made))

        await until("the servers") { question(model)?.what == .hosts(Self.review.riskyHosts) }
        #expect(heard.choices.withLock { $0 } == [choices.made])
        model.reply(.allowed)
        await until("the variables") { question(model)?.what == .variables([]) }
        model.reply(.later)
        await until("done") { !model.sync.isRunning }
        #expect(model.sync == .done("Laptop", .made()))
        #expect(heard.allowed.withLock { $0 } == [true, false])
        screen.cancel()
    }

    @Test func theUserEndsTheSyncAtAQuestion() async {
        let heard = Heard()
        let devices = asking(heard)
        let model = model(devices)
        let screen = await shown(model)
        model.sync(with: "Laptop")
        await until("the review") { question(model) != nil }
        model.cancel()
        await until("ended") { model.sync == .idle }
        #expect(devices[\.cancels] == 1)
        #expect(heard.choices.withLock { $0 } == [nil])
        screen.cancel()
    }

    /// The app leaves the screen, and the vault locks: nothing is decided.
    @Test func leavingTheAppAtAQuestionDecidesNothing() async {
        let heard = Heard()
        let devices = asking(heard)
        let model = model(devices)
        let screen = await shown(model)
        model.sync(with: "Laptop")
        await until("the review") { question(model) != nil }
        model.reply(.choices(Self.nothing))
        await until("the servers") { question(model)?.what == .hosts(Self.review.riskyHosts) }
        model.leave()
        #expect(devices[\.cancels] == 1)
        await until("ended") { !model.sync.isRunning }
        // The core asks on, as it hears of the end only when it speaks.
        #expect(heard.allowed.withLock { $0 } == [false, false])
        screen.cancel()
    }

    @Test func aQuestionWaitsForTheNextSyncOnceItsScreenGoes() async {
        let heard = Heard()
        let devices = asking(heard)
        let model = model(devices)
        let screen = await shown(model)
        model.sync(with: "Laptop")
        await until("the review") { question(model) != nil }
        screen.cancel()
        await until("done") { !model.sync.isRunning }
        #expect(heard.choices.withLock { $0 } == [Self.nothing])
        #expect(heard.allowed.withLock { $0 } == [false, false], "nor is it asked anything more")
        #expect(devices[\.cancels] == 0, "the rest is synced")
    }

    /// One screen of the devices closes after the next has opened.
    @Test func aQuestionStaysOnTheNextScreen() async {
        let model = model(asking(Heard()))
        let screen = await shown(model)
        model.sync(with: "Laptop")
        await until("the review") { question(model) != nil }
        let next = Task { await model.stay() }
        for _ in 0..<20 { await Task.yield() }
        screen.cancel()
        await screen.value
        #expect(question(model) != nil)
        next.cancel()
        await until("done") { !model.sync.isRunning }
    }

    /// The user can't take back what the core may have acted on.
    @Test func theFirstReplyCounts() {
        let question = SyncQuestion(.hosts([]), from: "Laptop")
        question.reply(.cancel)
        question.reply(.allowed)
        if case .cancel = question.wait(.seconds(1)) {} else { Issue.record("another reply") }
    }

    @Test func whatNobodyAnswersWaits() {
        let events = Mutex(0)
        let talk = SyncTalk(patience: .milliseconds(10)) { _ in events.withLock { $0 += 1 } }
        #expect(talk.decide(peer: "Laptop", review: Self.review) == Self.nothing)
        #expect(!talk.allowRiskyHosts(peer: "Laptop", hosts: []))
        #expect(!talk.allowRiskyVariables(peer: "Laptop", environments: []))
        #expect(!talk.takesAuto())
    }

    /// Its own user decides there.
    @Test func aSyncAnotherDeviceStartedAsksNothing() async {
        let devices = FakeDevices(Self.both)
        let model = model(devices)
        let screen = await shown(model)
        await until("listens") { devices[\.isListening] }
        let talk = devices.state.withLock { $0.talk }
        talk?.started(peer: "Laptop", incoming: true)
        await until("running") { model.sync.isRunning }
        let choices = await Task.detached { talk?.decide(peer: "Laptop", review: Self.review) }.value
        #expect(choices == Self.nothing && model.sync == .running("Laptop"))
        screen.cancel()
    }

    @Test func onlyWhatTheUserChoseIsDecided() {
        #expect(
            Self.nothing
                == SyncChoices(
                    mine: [], theirs: [], apply: [], decline: [], delete: false, vaultMine: [], vaultTheirs: [],
                    vaultApply: [], vaultDecline: []
                )
        )
        var choices = ReviewChoices()
        choices.hosts = ["a": .mine, "b": .theirs]
        choices.vault = ["c": .mine, "d": .theirs]
        choices.riskyHosts = ["e": true, "f": false, "g": true]
        choices.riskyHosts["g"] = nil
        choices.riskyVault = ["h": true, "i": false]
        choices.deletes = true
        #expect(
            choices.made
                == SyncChoices(
                    mine: ["a"], theirs: ["b"], apply: ["e"], decline: ["f"], delete: true, vaultMine: ["c"],
                    vaultTheirs: ["d"], vaultApply: ["h"], vaultDecline: ["i"]
                )
        )
    }

    @Test func aConflictSaysWhatDiffers() {
        func conflict(_ kind: VaultItemKind, _ fields: [(String, String)], toBin: Bool = false) -> VaultItemConflict {
            VaultItemConflict(
                id: "1", kind: kind, label: "Mail", deletedHere: false, deletedThere: false,
                fields: fields.map { ConflictField(id: $0.0, label: $0.1, mayShow: true) }, toBin: toBin
            )
        }
        func list(_ keys: [String.LocalizationValue]) -> String {
            keys.map { String(localized: $0) }.formatted(.list(type: .and, width: .narrow))
        }
        let login = conflict(
            .login, [("s:UserName", "UserName"), ("s:URL", "URL"), ("icon", "icon"), ("fg", "fg"), ("group", "group")]
        )
        #expect(login.differing == list(["User name", "Website", "Look and settings", "Folder"]))
        #expect(conflict(.shared, [("s:Password", "Password")]).differing == String(localized: "Value"))
        // An environment's variable goes by its own name.
        #expect(conflict(.environment, [("s:env.URL", "URL")]).differing == "URL")
        #expect(login.story("Laptop").key == "Changed here and on %@")
        #expect(conflict(.login, [], toBin: true).story("Laptop").key == "Changed here, moved to the recycle bin on %@")
        let review = SyncReview.made {
            $0.hostDeletions = ["web"]
            $0.vaultDeletions = [
                VaultItem(id: "1", kind: .login, label: "Old", fromBin: false, risky: []),
                VaultItem(id: "2", kind: .login, label: "Older", fromBin: true, risky: []),
            ]
        }
        #expect(review.deletions == ["Old", String(localized: "\("Older") (from the recycle bin)"), "web"])
    }

    private static let loss = LossQuestion(device: .made("Laptop"), by: .made("Mac mini"))

    @Test func aLostDeviceIsAskedAbout() async throws {
        let devices = FakeDevices(Self.both) { _, _ in .failed(peer: "Laptop", reason: .lossAsked) }
        let model = model(devices)
        let screen = await shown(model)
        #expect(model.questions.isEmpty)
        let laptop = try #require(model.devices.last)
        #expect(!model.isAsked(about: laptop))
        // The sync brings the question, which says it all.
        devices.state.withLock { $0.questions = [Self.loss] }
        model.sync(with: "Laptop")
        await until("asked") { model.sync == .idle }
        #expect(model.questions == [Self.loss] && model.isAsked(about: laptop))

        devices.state.withLock { $0.refusal = .wrongPassphrase }
        #expect(await model.answer(Self.loss, .by, .notYet) == .failed(.wrongMaster))
        #expect(model.questions == [Self.loss])
        devices.state.withLock { $0.refusal = nil }
        let changes = session.changes
        #expect(await model.answer(Self.loss, .by, .masterPassword(password: "yes")) == .done)
        #expect(model.questions.isEmpty && session.changes == changes + 1)
        #expect(devices[\.answers.count] == 1 && devices.state.withLock { $0.answers.first?.0 } == .by)

        // One that was answered elsewhere, or by a removal.
        devices.state.withLock { $0.refusal = .notFound }
        #expect(await model.answer(Self.loss, .neither) == .closed)
        await model.isMine(laptop)
        #expect(devices[\.mine] == ["Laptop"])
        screen.cancel()
    }

    @Test func aDeviceIsToldByWhereItCameFrom() throws {
        let (kind, day) = (String(localized: "Computer"), try #require(SyncTime.day("2026-05-03T10:00:00Z")))
        #expect(DeviceKnown.made("Laptop").origin == String(localized: "\(kind) · added to the vault on \(day)"))
        #expect(
            DeviceKnown.made("Laptop") { $0.addedHere = true }.origin
                == String(localized: "\(kind) · added here on \(day)")
        )
        let through = String(localized: "\(kind) · added through \("Mac mini") on \(day)")
        #expect(
            DeviceKnown.made("Laptop") {
                $0.from = "Mac mini"
                $0.firstName = "Old laptop"
            }.origin == String(localized: "\(through) as “\("Old laptop")”")
        )
        #expect(DeviceKnown.made("iPad") { ($0.since, $0.phone) = ("", true) }.origin == String(localized: "Phone"))
    }
}
