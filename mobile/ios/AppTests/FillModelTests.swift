import AuthenticationServices
import Foundation
import SshkmCore
import Synchronization
import Testing

@testable import SSHKeyManager

/// Filling a login in the AutoFill extension, from Face ID to the login iOS
/// gets.
@MainActor
struct FillModelTests {
    /// The sheet with all that is made up around it.
    @MainActor
    private final class Sheet {
        let vault: FakeFillVault
        let keys = FakeKeys()
        let clock = FakeClock()
        let file = UnlockFile.made()
        /// What iOS got: nothing yet, no login (`nil`), or one.
        private(set) var given: [FillValues?] = []
        /// Each time iOS got something.
        let ends = AsyncStream<Void>.makeStream()
        private(set) var model: FillModel!

        init(
            _ vault: FakeFillVault = FakeFillVault(), login: String? = nil, on address: String? = "https://example.com",
            room: UInt64? = nil, rests: AsyncStream<Void>? = nil
        ) throws {
            self.vault = vault
            keys.state.withLock { $0.kept = [FakeFillVault.id: FakeFillVault.key] }
            try remember()
            model = FillModel(
                .init(services: address.map { [.url(address: $0)] } ?? [], login: login), vault: vault, keys: keys,
                file: file, now: { [clock] in clock.now }, room: { room },
                rest: { [clock] seconds in
                    // Time stands still, but for a test that lets it pass.
                    guard let rests else { return _ = try? await Task.sleep(for: .seconds(24 * 3600)) }
                    for await _ in rests { return clock.passes(seconds) }
                }
            ) { [unowned self] in
                given.append($0)
                ends.continuation.yield()
            }
        }

        /// Face ID is on, and the master password was typed just now.
        func remember(_ change: (inout UnlockRecord) -> Void = { _ in }) throws {
            var record = UnlockRecord(
                link: .init(vault: FakeFillVault.id, slot: "slot", enrolment: Data([1])), master: clock.now
            )
            change(&record)
            try file.save(record)
        }

        var asked: Int { keys.state.withLock { $0.asked } }
        var suggested: [String]? {
            if case .choosing(let choice) = model.state { choice.suggested.map(\.title) } else { nil }
        }
        var others: [String]? {
            if case .choosing(let choice) = model.state { choice.others.map(\.title) } else { nil }
        }

        /// The vault is out of memory, once what was asked of it is done.
        func isLocked() async -> Bool {
            for _ in 0..<1000 where await vault.isOpen { await Task.yield() }
            return await !vault.isOpen
        }
    }

    @Test func thoseThatBelongThereComeFirst() async throws {
        let sheet = try Sheet(
            FakeFillVault([
                .made("Bank"), .made("Forge", url: "https://example.com"), .made("Old", url: "https://example.com", inTrash: true),
                .made("Server", kind: .host, host: "db"),
            ])
        )
        await sheet.model.start()
        #expect(sheet.suggested == ["Forge"] && sheet.others == ["Bank"])
        guard case .choosing(let choice) = sheet.model.state else { return }
        #expect(choice.host == "example.com" && !choice.missing)
        #expect(sheet.asked == 1 && sheet.given.isEmpty)
    }

    @Test func aLoginGoesToIOSAndTheVaultOutOfMemory() async throws {
        let sheet = try Sheet()
        await sheet.model.start()
        await sheet.model.picked("Forge")
        #expect(sheet.given == [FillValues(username: "", password: "password of Forge")])
        // Before iOS has it: the extension may be stopped then.
        #expect(await sheet.vault.calls == ["open", "fill Forge", "lock"])
        // The list is gone too.
        #expect(sheet.model.state == .working)
        // What comes after has nothing to say.
        await sheet.model.picked("Mail")
        sheet.model.cancel()
        #expect(sheet.given.count == 1)
    }

    @Test func aLoginPickedInIOSNeedsNoList() async throws {
        let sheet = try Sheet(login: "Mail")
        await sheet.model.start()
        #expect(sheet.asked == 1)
        #expect(sheet.given == [FillValues(username: "", password: "password of Mail")])
    }

    /// iOS had it on its list still.
    @Test func aLoginThatIsGoneLeavesTheOthersToChooseFrom() async throws {
        let sheet = try Sheet(FakeFillVault([.made("Forge"), .made("Mail", inTrash: true)]), login: "Mail")
        await sheet.model.start()
        #expect(sheet.others == ["Forge"] && sheet.given.isEmpty)
        guard case .choosing(let choice) = sheet.model.state else { return }
        #expect(choice.missing)
    }

    @Test(arguments: [nil, "Forge"])
    func aLoginOfAnotherSiteWaitsForTheAnswer(login: String?) async throws {
        let sheet = try Sheet(login: login)
        await sheet.vault.says(.askSite(savedFor: "example.org"), to: "Forge")
        await sheet.model.start()
        if login == nil { await sheet.model.picked("Forge") }
        let question = FillModel.Question(login: "Forge", title: "Forge", host: "example.com", savedFor: "example.org")
        #expect(sheet.model.question == question && sheet.given.isEmpty)
        // No other one meanwhile.
        await sheet.model.picked("Mail")
        #expect(sheet.model.question == question)

        await sheet.model.fillAnyway()
        #expect(sheet.model.question == nil)
        #expect(sheet.given == [FillValues(username: "", password: "password of Forge")])
        #expect(await sheet.vault.calls == ["open", "fill Forge, sure", "lock"])
    }

    /// iOS named something, and not even its host can be read: the question has
    /// none to name.
    @Test(arguments: [nil, "Forge"])
    func aSiteThatCantBeReadIsAskedAbout(login: String?) async throws {
        let sheet = try Sheet(login: login, on: "about:blank")
        await sheet.vault.says(.askSite(savedFor: "example.com"), to: "Forge")
        await sheet.model.start()
        if login == nil { await sheet.model.picked("Forge") }
        #expect(sheet.model.question == .init(login: "Forge", title: "Forge", host: nil, savedFor: "example.com"))
        #expect(sheet.given.isEmpty)
        await sheet.model.fillAnyway()
        #expect(await sheet.vault.calls == ["open", "fill Forge, sure", "lock"])
    }

    /// What iOS names always reaches the core, of whatever kind it is.
    @Test func nothingIOSNamesIsLeftOut() throws {
        typealias Service = ASCredentialServiceIdentifier
        let later = try #require(Service.IdentifierType(rawValue: 99))
        #expect(FillService(Service(identifier: "example.com", type: .domain)) == .domain(name: "example.com"))
        #expect(FillService(Service(identifier: "about:blank", type: .URL)) == .url(address: "about:blank"))
        #expect(FillService(Service(identifier: "example.com", type: later)) == .unknown)
    }

    @Test func whoeverSaysNoIsBackAtTheList() async throws {
        let sheet = try Sheet()
        await sheet.vault.says(.askSite(savedFor: ""), to: "Forge")
        await sheet.model.start()
        await sheet.model.picked("Forge")
        sheet.model.dontFill()
        #expect(sheet.model.question == nil && sheet.others == ["Forge", "Mail"] && sheet.given.isEmpty)
        await sheet.model.fillAnyway()
        #expect(sheet.given.isEmpty)
    }

    @Test func whoeverSaysNoToALoginPickedInIOSIsBackInTheApp() async throws {
        let sheet = try Sheet(login: "Forge")
        await sheet.vault.says(.askSite(savedFor: "example.org"), to: "Forge")
        await sheet.model.start()
        sheet.model.dontFill()
        #expect(sheet.given == [nil])
        #expect(await sheet.isLocked())
    }

    @Test func whatIsNeverFilledSaysWhy() async throws {
        let insecure = try Sheet(on: "http://example.com")
        await insecure.vault.says(.refused(reason: .insecurePage), to: "Forge")
        await insecure.model.start()
        await insecure.model.picked("Forge")
        #expect(insecure.model.state == .stopped(.insecure("example.com")))

        let empty = try Sheet()
        await empty.vault.hasNothing(in: "Forge")
        await empty.model.start()
        await empty.model.picked("Forge")
        #expect(empty.model.state == .stopped(.nothingInIt))
        for sheet in [insecure, empty] {
            #expect(await sheet.isLocked())
            #expect(sheet.given.isEmpty)
        }
    }

    /// What can stand in the way of the vault.
    enum Obstacle: CaseIterable {
        case noVault, received, notSetUp, denied, off, ofAnotherVault, changed, restarted, weekLater, noSlot
    }

    /// Each comes before the question for a face, which would open nothing.
    @Test(arguments: Obstacle.allCases)
    func whatStandsInTheWayIsSaidWithoutAsking(obstacle: Obstacle) async throws {
        let sheet = try Sheet()
        let stop: FillStop
        switch obstacle {
        case .noVault:
            await sheet.vault.isThere(as: .missing)
            stop = .noVault
        case .received:
            await sheet.vault.isThere(as: .received)
            stop = .noVault
        case .notSetUp:
            sheet.keys.state.withLock { $0.biometry?.state = .notSetUp }
            stop = .faceNotSetUp(.face)
        case .denied:
            sheet.keys.state.withLock { $0.biometry?.state = .denied }
            stop = .faceDenied(.face)
        case .off:
            try sheet.remember { $0.link = nil }
            stop = .faceOff(.face)
        case .ofAnotherVault:
            try sheet.remember { $0.link?.vault = "another" }
            stop = .faceOff(.face)
        case .changed:
            try sheet.remember {
                $0.link = nil
                $0.off = .changed
            }
            stop = .changed(.face)
        case .restarted:
            sheet.clock.restarts()
            stop = .afterRestart(.face)
        case .weekLater:
            sheet.clock.passes(7 * 24 * 3600)
            stop = .weekly(.face)
        case .noSlot:
            await sheet.vault.has(slots: [:])
            stop = .gone(.face)
        }
        await sheet.model.start()
        #expect(sheet.model.state == .stopped(stop))
        #expect(sheet.asked == 0 && sheet.given.isEmpty)
        #expect(await !sheet.vault.calls.contains("open"))
    }

    @Test func aVaultThatNeedsMoreMemoryThanThereIsStaysClosed() async throws {
        let vault = FakeFillVault()
        await vault.takes(100)
        let sheet = try Sheet(vault, room: 99)
        await sheet.model.start()
        #expect(sheet.model.state == .stopped(.tooLarge) && sheet.asked == 0)
        let roomy = try Sheet(vault, room: 100)
        await roomy.model.start()
        #expect(roomy.others == ["Forge", "Mail"])
    }

    @Test func aKeyThatIsGoneSaysWhy() async throws {
        let gone = try Sheet()
        gone.keys.state.withLock { $0.kept = [:] }
        await gone.model.start()
        #expect(gone.model.state == .stopped(.gone(.face)))

        let changed = try Sheet()
        changed.keys.state.withLock {
            $0.kept = [:]
            $0.biometry?.enrolment = Data([2])
        }
        await changed.model.start()
        #expect(changed.model.state == .stopped(.changed(.face)))
        // The app says so itself, and offers it again: nothing was written.
        #expect(try changed.file.load().link != nil)
    }

    @Test func aFaceThatFailedMayTryAgain() async throws {
        let sheet = try Sheet()
        sheet.keys.state.withLock { $0.refusal = .failed(.face) }
        await sheet.model.start()
        #expect(sheet.model.state == .stopped(.failed(.faceFailed("Face ID"))))
        sheet.keys.state.withLock { $0.refusal = nil }
        await sheet.model.start()
        #expect(sheet.others == ["Forge", "Mail"])
    }

    @Test func whoeverTurnsTheQuestionDownIsBackInTheApp() async throws {
        let sheet = try Sheet()
        sheet.keys.state.withLock { $0.refusal = .cancelled }
        await sheet.model.start()
        #expect(sheet.given == [nil])
    }

    /// The app wrote one of the vault's files between the two being read.
    @Test func filesOfTwoMomentsAreReadAgain() async throws {
        let sheet = try Sheet()
        await sheet.vault.misses(2)
        await sheet.model.start()
        #expect(sheet.others == ["Forge", "Mail"])
        #expect(await sheet.vault.calls == ["open", "open", "open"])
        // With the face just given.
        #expect(sheet.asked == 1)

        let broken = try Sheet()
        await broken.vault.misses(.max)
        await broken.model.start()
        #expect(broken.model.state == .stopped(.gone(.face)))
    }

    /// The sheet goes while the vault opens: it opens for nobody.
    @Test func aVaultThatOpensTooLateIsLocked() async throws {
        let sheet = try Sheet()
        await sheet.vault.beforeOpening { [weak model = sheet.model] in await model?.cancel() }
        await sheet.model.start()
        #expect(sheet.given == [nil] && sheet.model.state == .working)
        #expect(await sheet.isLocked())
        #expect(await sheet.vault.calls.last == "lock")
        await sheet.model.start()
        #expect(sheet.asked == 1)
    }

    @Test func aSheetNobodyUsesGoes() async throws {
        let sheet = try Sheet()
        await sheet.model.start()
        sheet.clock.passes(59)
        #expect(sheet.model.endIfIdle() == 1)
        sheet.model.used()
        sheet.clock.passes(59)
        #expect(sheet.model.endIfIdle() == 1 && sheet.given.isEmpty)
        sheet.clock.passes(1)
        _ = sheet.model.endIfIdle()
        #expect(sheet.given == [nil] && sheet.model.state == .working)
        #expect(await sheet.isLocked())
    }

    /// What an open vault can wait behind.
    enum Wait: CaseIterable { case list, questionOverTheList, questionAlone }

    /// Whatever the sheet shows: a login picked in iOS brings its question
    /// without a list.
    @Test(.timeLimit(.minutes(1)), arguments: Wait.allCases)
    func anOpenVaultWaitsAMinuteForTheUser(wait: Wait) async throws {
        let rests = AsyncStream<Void>.makeStream()
        let sheet = try Sheet(login: wait == .questionAlone ? "Forge" : nil, rests: rests.stream)
        await sheet.vault.says(.askSite(savedFor: "example.org"), to: "Forge")
        await sheet.model.start()
        if wait == .questionOverTheList { await sheet.model.picked("Forge") }
        #expect((sheet.model.question != nil) == (wait != .list))
        #expect(await sheet.vault.isOpen && sheet.given.isEmpty)

        let opened = sheet.clock.now.uptime
        for _ in 0..<100 { rests.continuation.yield() }
        for await _ in sheet.ends.stream { break }
        #expect(sheet.clock.now.uptime - opened == FillModel.idle)
        #expect(sheet.given == [nil] && sheet.model.question == nil)
        #expect(await sheet.isLocked())
    }
}

/// The extension beside the app, each with the real core on the same files.
@MainActor
struct FillBesideTheAppTests {
    private final class Parent {
        let url = FileManager.default.temporaryDirectory.appending(path: "fill-\(UUID().uuidString)")
        deinit { try? FileManager.default.removeItem(at: url) }
    }

    private let parent = Parent()
    private let keys = FakeKeys()

    /// A vault that Face ID opens, with one login.
    private func made(_ name: AppFolder.Name, _ title: String) async throws -> CoreVault {
        let folder = try AppFolder(in: parent.url, name)
        let vault = CoreVault(PhoneVault(folder: folder.vault.path))
        _ = try await vault.create("a made-up master password")
        _ = try await vault.addLogin(LoginInput(title: title, username: "me", password: "password of \(title)"))
        let slot = try await vault.enableDeviceUnlock()
        let id = try #require(try await vault.info().vaultId)
        keys.state.withLock { $0.kept[id] = slot.key }
        try folder.unlock.save(UnlockRecord(link: .init(vault: id, slot: slot.slotId, enrolment: Data([1])), master: .now()))
        return vault
    }

    private func sheet(login: String? = nil, _ given: @escaping (FillValues?) -> Void = { _ in }) -> FillModel {
        let folder = AppFolder(readIn: parent.url)
        return FillModel(
            .init(services: [], login: login), vault: CoreFillVault(PhoneVault(folder: folder.vault.path)), keys: keys,
            file: folder.unlock, room: { nil }, finish: given
        )
    }

    private func titles(_ model: FillModel) -> [String]? {
        if case .choosing(let choice) = model.state { choice.others.map(\.title) } else { nil }
    }

    @Test func aLoginIsFilledFromTheAppsVault() async throws {
        let vault = try await made(.current, "Forge")
        let id = try #require(try await vault.logins().first?.id)
        var given: [FillValues?] = []
        await sheet(login: id) { given.append($0) }.start()
        #expect(given == [FillValues(username: "me", password: "password of Forge")])
    }

    /// Nothing there, and nothing after: the extension makes no folder.
    @Test func withoutAVaultNothingIsMade() async {
        let model = sheet()
        await model.start()
        #expect(model.state == .stopped(.noVault))
        #expect(!FileManager.default.fileExists(atPath: parent.url.path))
    }

    /// The app saves an entry again and again, each time in a new file.
    @Test func whileTheAppWritesItIsTheVaultBeforeOrAfter() async throws {
        let vault = try await made(.current, "0")
        let writing = Task {
            for n in 1...30 { _ = try await vault.addLogin(LoginInput(title: "\(n)")) }
        }
        var (before, openings) = (0, 0)
        while before < 31 {
            let model = sheet()
            await model.start()
            let count = try #require(titles(model)?.count, "\(model.state)")
            #expect(count >= before)
            (before, openings) = (count, openings + 1)
            model.cancel()
        }
        try await writing.value
        #expect(openings > 1)
    }

    /// Another vault takes the place of the one here, again and again: the
    /// sheet has all of one, or says that Face ID opens nothing here.
    @Test func whileTheVaultIsReplacedItIsOneOfTheTwo() async throws {
        _ = try await made(.current, "old")
        _ = try await made(.next, "new")
        let done = Mutex(false)
        let url = parent.url
        let swapping = Task.detached {
            while !done.withLock({ $0 }) { try AppFolder.swap(in: url) }
        }
        for _ in 0..<25 {
            let model = sheet()
            await model.start()
            switch model.state {
            case .choosing: #expect([["old"], ["new"]].contains(titles(model)))
            case .stopped(.faceOff), .stopped(.gone): break
            default: Issue.record("\(model.state)")
            }
            model.cancel()
        }
        done.withLock { $0 = true }
        try await swapping.value
    }
}
