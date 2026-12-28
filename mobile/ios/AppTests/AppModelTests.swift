import Foundation
import SshkmCore
import Synchronization
import Testing

@testable import SSHKeyManager

/// Replacing this iPhone's vault with a computer's, with the real core: until
/// the new one has opened, the old one is there as it was, however it ends.
@MainActor
struct AppModelTests {
    /// This iPhone with its real device key, and a computer that is made up.
    private struct Device: PairingBridge, Alone {
        let core: CoreDevice
        let computer: FakeComputer

        func read(_ text: String) throws -> ScannedCode { try computer.read(text) }
        func pair(_ code: ScannedCode, _ ui: any ConversationUi) async throws -> PairingEnd {
            _ = try await core.key()
            return try await computer.pair(code, ui)
        }
        func cancel() { computer.cancel() }
        func startOverAhead() async throws -> StartOverAhead { try await core.startOverAhead() }
    }

    /// What the computer does with this iPhone's vault.
    private typealias Meeting = @Sendable (PhoneVault, any ConversationUi) throws -> PairingEnd

    /// The app's folder, gone when the test ends.
    private final class Parent {
        let url = FileManager.default.temporaryDirectory.appending(path: "app-\(UUID().uuidString)")
        deinit { try? FileManager.default.removeItem(at: url) }
    }

    private let parent = Parent()
    private let deviceKeys = FakeDeviceKeys()
    private let faceKeys = FakeKeys()
    /// iOS's list of logins, and the app's hand on it.
    private let store = FakeFillStore()

    /// The computer's user says yes, and a vault comes.
    private static let gives: Meeting = { vault, ui in
        // It hears of no vault here.
        guard try vault.info().status == .missing else { return .failed(reason: .otherVault) }
        ui.show(peer: "Laptop", step: .compare(code: "123456"))
        guard FakeComputer.answer(ui) == .matches else { return .failed(reason: .declined) }
        try vault.receiveTestVault(scratch: FileManager.default.temporaryDirectory.path)
        return .received(computer: "Laptop")
    }

    /// The app as it starts.
    private func started(_ meeting: @escaping Meeting = gives) async -> AppModel {
        let fill = FillList(store: store, settings: .made())
        let app = AppModel(parent: parent.url, deviceKeys: deviceKeys, faceKeys: faceKeys, fill: fill) { [deviceKeys] in
            let vault = $1
            return Device(
                core: CoreDevice(folder: $0.url, name: "iPhone", keys: deviceKeys, vault: vault),
                computer: FakeComputer { try meeting(vault, $0) }
            )
        }
        await app.home.session.refresh()
        return app
    }

    /// With a vault made here: an entry, Face ID on, its recovery key unsaved.
    private func startedWithVault(_ meeting: @escaping Meeting = gives) async throws -> AppModel {
        let app = await started(meeting)
        let session = app.home.session
        #expect(await session.create("the old one", again: "the old one"))
        await session.hideRecoveryKey(saved: false)
        _ = try await session.change { try await $0.addLogin(.forge) }
        #expect(await session.setDeviceUnlock(true) == nil)
        // It makes the device key.
        #expect(try await app.ahead().onlyHere.map(\.title) == ["Forge"])
        return app
    }

    private func url(_ name: AppFolder.Name) -> URL { AppFolder.url(in: parent.url, name) }
    private func isThere(_ name: AppFolder.Name) -> Bool { FileManager.default.fileExists(atPath: url(name).path) }

    /// Every file of the vault's folder, with what is in it.
    private func files() throws -> [String: Data] {
        let folder = url(.current)
        let paths = try FileManager.default.subpathsOfDirectory(atPath: folder.path)
        return try paths.reduce(into: [:]) { files, path in
            let file = folder.appending(path: path)
            if try file.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true {
                files[path] = try Data(contentsOf: file)
            }
        }
    }

    private func until(_ reached: () async -> Bool) async {
        for _ in 0..<500 where await !reached() { try? await Task.sleep(for: .milliseconds(10)) }
        #expect(await reached())
    }

    /// Scans the code, and says whether the codes match.
    private func pair(_ next: VaultHome, matches: Bool = true) async {
        next.pairing.scan()
        next.pairing.found("add")
        await until {
            next.pairing.state == .talking(.init(computer: "Laptop", step: .compare(code: "123456")))
        }
        next.pairing.compared(matches)
    }

    private func came(_ next: VaultHome) -> Bool {
        if case .received = next.session.state { true } else { false }
    }

    private func titles(_ app: AppModel) -> [String] {
        guard case .unlocked(let contents) = app.home.session.state else { return [] }
        return contents.logins.map(\.title)
    }

    /// The old vault as it was: in an app started anew it has the same files,
    /// and opens with Face ID. Nothing of the new one is left.
    private func theOldOneIsBack(_ before: [String: Data], _ keys: Set<String>) async throws {
        let app = await started()
        #expect(!isThere(.next))
        #expect(deviceKeys.names == keys)
        #expect(try files() == before)
        #expect(app.home.session.device.status == .ready)
        await app.home.session.unlockWithDevice()
        #expect(titles(app) == ["Forge"])
        #expect(app.home.session.isKeyUnsaved)
    }

    @Test func theNewVaultTakesThePlaceOnceItHasOpened() async throws {
        let app = try await startedWithVault()
        let (old, oldKeys) = (app.home.id, deviceKeys.names)
        let before = try files()
        try await app.replace()
        let next = try #require(app.next)
        #expect(app.home.id == old)
        await pair(next)
        await until { came(next) }

        // Not before its password is set.
        #expect(await app.finish("the new one", again: "another") == false)
        #expect(next.session.problem == .mismatch)
        #expect(app.home.id == old && titles(app) == ["Forge"])
        #expect(try files() == before)

        #expect(await app.finish("the new one", again: "the new one"))
        #expect(app.next == nil && app.problem == nil)
        #expect(app.home.id != old)
        #expect(titles(app).contains("GitHub") && !titles(app).contains("Forge"))
        #expect(!isThere(.next))
        // A device key of its own, and nothing for Face ID to open.
        #expect(deviceKeys.names.count == 1 && deviceKeys.names.isDisjoint(with: oldKeys))
        #expect(faceKeys.state.withLock { $0.kept.isEmpty })
        #expect(app.home.session.device.offered && !app.home.session.isKeyUnsaved)
        // The user's other devices may list what this iPhone was.
        let replaced = try String(contentsOf: url(.current).appending(path: "device/replaced"), encoding: .utf8)
        #expect([replaced] == Array(oldKeys))

        let again = await started()
        #expect(again.home.session.state == .locked)
        #expect(await again.home.session.unlock("the old one") == false)
        #expect(await again.home.session.unlock("the new one"))
        #expect(titles(again).contains("GitHub"))
    }

    /// iOS never offers a login of the vault that went, nor one of a vault that
    /// may never take the place.
    @Test func iOSOffersOnlyWhatTheVaultHereHas() async throws {
        let app = try await startedWithVault()
        let offered = { [store] in store.state.withLock { Set($0.list.map(\.username)) } }
        await until { offered() == ["octo"] }
        try await app.replace()
        let next = try #require(app.next)
        await pair(next)
        await until { came(next) }
        #expect(offered() == ["octo"])

        #expect(await app.finish("the new one", again: "the new one"))
        await until { offered().contains("octo-dev@example.com") }
        // Emptied before the old vault went, and never of both.
        let lists = store.state.withLock { $0.lists }
        let emptied = try #require(lists.lastIndex(of: []))
        #expect(lists[..<emptied].allSatisfy { !$0.contains("octo-dev@example.com") })
        #expect(lists[emptied...].allSatisfy { !$0.contains("octo") })
    }

    /// How a pairing ends without a vault, by either side.
    @Test(arguments: [Failure.peerDeclined, .peerLeft, .codeClosed, .timedOut, .notSaved, .wrongComputer])
    func aPairingThatBreaksOffChangesNothing(reason: Failure) async throws {
        let app = try await startedWithVault { _, _ in .failed(reason: reason) }
        let (before, keys) = (try files(), deviceKeys.names)
        try await app.replace()
        let next = try #require(app.next)
        next.pairing.scan()
        next.pairing.found("add")
        await until { next.pairing.state == .failed(.pairing(reason)) }
        #expect(try files() == before)

        app.keep()
        #expect(app.next == nil)
        #expect(titles(app) == ["Forge"], "open, as it was")
        await until { !isThere(.next) }
        try await theOldOneIsBack(before, keys)
    }

    /// Where the user goes back.
    enum Point: CaseIterable { case start, scanning, comparing, differs, came }

    @Test(arguments: Point.allCases)
    func whoeverGoesBackHasTheOldVault(point: Point) async throws {
        let app = try await startedWithVault()
        let (before, keys) = (try files(), deviceKeys.names)
        try await app.replace()
        let next = try #require(app.next)
        #expect(app.home.auto.holds == [.replacing] && next.auto.holds == [.replacing])
        switch point {
        case .start: break
        case .scanning: next.pairing.scan()
        case .comparing:
            next.pairing.scan()
            next.pairing.found("add")
            await until { next.pairing.state != .talking(.init(step: .connecting)) }
        case .differs:
            await pair(next, matches: false)
            await until { next.pairing.state == .failed(.pairing(.declined)) }
        case .came:
            // "This isn't my vault", too.
            await pair(next)
            await until { came(next) }
        }
        app.keep()
        #expect(app.next == nil && app.home.auto.holds.isEmpty)
        #expect(titles(app) == ["Forge"])

        // And may try again at once, with nothing left of the first time.
        try await app.replace()
        #expect(app.next.map { $0.id != next.id } == true)
        #expect(deviceKeys.names == keys)
        app.keep()
        await until { !isThere(.next) }
        try await theOldOneIsBack(before, keys)
    }

    /// Where the app ends.
    enum End: CaseIterable { case start, comparing, came, written }

    @Test(arguments: End.allCases)
    func anAppThatEndedStartsWithTheOldVault(end: End) async throws {
        let app = try await startedWithVault()
        let (before, keys) = (try files(), deviceKeys.names)
        try await app.replace()
        let next = try #require(app.next)
        switch end {
        case .start: break
        case .comparing:
            next.pairing.scan()
            next.pairing.found("add")
            await until { next.pairing.state != .talking(.init(step: .connecting)) }
        case .came:
            await pair(next)
            await until { came(next) }
        case .written:
            await pair(next)
            await until { came(next) }
            // Its files are there, and it hasn't taken the place yet.
            #expect(await next.session.setMasterPassword("the new one", again: "the new one"))
            #expect(FileManager.default.fileExists(atPath: url(.next).appending(path: "vault/vault.kdbx").path))
        }
        #expect(isThere(.next))
        try await theOldOneIsBack(before, keys)
        next.pairing.cancel()
    }

    /// The new vault is in its place, and the app ended before the old one was
    /// deleted.
    @Test func anAppThatEndedAfterwardsStartsWithTheNewVault() async throws {
        let app = try await startedWithVault()
        let oldKeys = deviceKeys.names
        try await app.replace()
        let next = try #require(app.next)
        await pair(next)
        await until { came(next) }
        #expect(await next.session.setMasterPassword("the new one", again: "the new one"))
        await next.session.lock()
        await app.home.session.lock()
        try AppFolder.swap(in: parent.url)
        #expect(FileManager.default.fileExists(atPath: url(.next).appending(path: "vault/vault.kdbx").path))

        let again = await started()
        #expect(!isThere(.next))
        #expect(deviceKeys.names.count == 1 && deviceKeys.names.isDisjoint(with: oldKeys))
        #expect(again.home.session.state == .locked)
        #expect(!again.home.session.device.isOn)
        #expect(await again.home.session.unlock("the new one"))
        #expect(titles(again).contains("GitHub"))
        // What Face ID opened is no more.
        #expect(faceKeys.state.withLock { $0.kept.isEmpty })
    }

    @Test func aVaultThatCantTakeThePlaceLeavesTheOldOne() async throws {
        let app = try await startedWithVault()
        let (before, keys) = (try files(), deviceKeys.names)
        try await app.replace()
        let next = try #require(app.next)
        await pair(next)
        await until { came(next) }
        let access = { try FileManager.default.setAttributes([.posixPermissions: $0], ofItemAtPath: parent.url.path) }
        try access(0o500)
        let done = await app.finish("the new one", again: "the new one")
        try access(0o700)
        #expect(!done)
        #expect(app.next == nil)
        #expect(app.problem == .storage)
        #expect(app.home.session.state == .locked)
        try await theOldOneIsBack(before, keys)
    }

    @Test func leavingTheScreenMeanwhileLocksTheNewVault() async throws {
        let app = try await startedWithVault()
        try await app.replace()
        let next = try #require(app.next)
        await pair(next)
        await until { came(next) }
        let finished = Task { await app.finish("the new one", again: "the new one") }
        // By turns, not by the clock: the test is next on the main actor once
        // `finish` waits for the core, however busy the Mac is.
        while !app.busy { await Task.yield() }
        let old = app.home.session
        #expect(old.state != .locked)
        app.leave()
        #expect(old.state == .locked)
        // Nor can anyone go back now.
        app.keep()
        #expect(app.next != nil)
        #expect(await finished.value)
        #expect(app.next == nil)
        #expect(app.home.session.state == .locked)
        #expect(await app.home.session.unlock("the new one"))
        #expect(titles(app).contains("GitHub"))
    }

    /// iOS keeps the keys of an app that was deleted.
    @Test func aFirstStartForgetsTheKeysOfAnEarlierInstall() async throws {
        deviceKeys.keep(Data([1]), named: "old")
        faceKeys.state.withLock { $0.kept = ["old": Data([1])] }
        _ = await started()
        await until { deviceKeys.names.isEmpty && faceKeys.state.withLock { $0.kept.isEmpty } }

        deviceKeys.keep(Data([1]), named: "mine")
        faceKeys.state.withLock { $0.kept = ["mine": Data([1])] }
        _ = await started()
        try await Task.sleep(for: .milliseconds(50))
        #expect(deviceKeys.names == ["mine"])
        #expect(faceKeys.state.withLock { $0.kept.count } == 1)
    }

    @Test func anAppWithoutItsFolderSaysSo() async throws {
        try Data().write(to: parent.url)
        let app = await started()
        #expect(app.home.session.state == .failed(.storage))
        await #expect(throws: (any Error).self) { try await app.replace() }
        #expect(app.next == nil)
    }
}

extension LoginInput {
    fileprivate static var forge: LoginInput {
        LoginInput(title: "Forge", username: "octo", url: "https://forge.example.com", password: "first")
    }
}
