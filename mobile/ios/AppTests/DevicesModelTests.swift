import Foundation
import SshkmCore
import Synchronization
import Testing

@testable import SSHKeyManager

/// The user's devices and syncing with them, as the Devices screen shows it.
@MainActor
struct DevicesModelTests {
    final class World {
        var networks = [LocalNetwork(address: "192.0.2.5", prefix: 24)]
        /// The app has looked for a while.
        var isLate = false
        var name: String?
    }

    let world = World()
    let network = FakeNetwork()
    let time = FakeTime()
    let vault = FakeVault(.unlocked)
    let session: VaultSession

    init() { session = VaultSession.made(vault) }

    static let both = [MyDevice.made("iPhone", this: true), .made("Laptop")]

    func model(_ devices: FakeDevices) -> DevicesModel {
        devices.state.withLock { $0.known = ["laptop's": "Laptop"] }
        // Off, and with no network to look in.
        let auto = AutoSync(
            bridge: devices, session: session, discovery: FakeNetwork(), isOn: false, keep: { _ in },
            now: { [time] in time.now }, pause: { [time] in await time.pause($0) }, tell: { _ in }
        )
        return DevicesModel(
            bridge: devices, session: session, auto: auto, discovery: network, networks: { world.networks },
            pause: { pause in
                // The wait for answers is longer than any other.
                repeat { try? await Task.sleep(for: .milliseconds(5)) }
                while pause > .seconds(6) && !world.isLate && !Task.isCancelled
            },
            keepName: { world.name = $0 }
        )
    }

    func until(_ what: Comment, _ reached: () -> Bool) async {
        for _ in 0..<500 where !reached() { try? await Task.sleep(for: .milliseconds(10)) }
        #expect(reached(), what)
    }

    /// With its screen on, and the laptop found.
    func shown(_ model: DevicesModel) async -> Task<Void, Never> {
        await session.refresh()
        let screen = Task { await model.stay() }
        await until("looks") { network[\.isLooking] }
        network.finds(.services([.made("laptop's"), .made("a neighbour's")]))
        await until("finds the laptop") { !model.found.isEmpty }
        return screen
    }

    @Test func itLooksAndIsReachableOnlyWhileTheScreenIsOn() async {
        let devices = FakeDevices(Self.both)
        let model = model(devices)
        let screen = await shown(model)
        #expect(model.found.keys.sorted() == ["Laptop"] && model.sight == .found)
        await until("reachable") { model.isReachable }
        #expect(devices[\.isListening] && devices[\.isReachable])
        #expect(network[\.announced] == [["name 1"]] && network[\.ports] == [40001])

        screen.cancel()
        await screen.value
        await until("quiet") { !network[\.isLooking] && !network[\.isAnnounced] }
        #expect(!devices[\.isListening] && !model.isReachable && model.found.isEmpty)
        #expect(!devices[\.isReachable])
        #expect(model.devices == Self.both, "the list stays")
    }

    @Test func newNamesAreAnnouncedOnTheSamePort() async {
        let devices = FakeDevices(Self.both)
        let model = model(devices)
        let screen = await shown(model)
        await until("reachable") { model.isReachable }
        devices.state.withLock { $0.names = ["name 2", "an older key's"] }
        await until("announces them") { network[\.announced].last == ["name 2", "an older key's"] && model.isReachable }
        #expect(devices[\.listens] == 1 && network[\.ports] == [40001, 40001])
        screen.cancel()
    }

    @Test func anotherNetworkMeansAnotherPort() async {
        let devices = FakeDevices(Self.both)
        let model = model(devices)
        let screen = await shown(model)
        await until("reachable") { model.isReachable }
        world.networks = [LocalNetwork(address: "198.51.100.5", prefix: 24)]
        await until("listens there") { network[\.ports].last == 40002 && model.isReachable }
        screen.cancel()
    }

    @Test func whatBonjourRefusesIsTriedAgain() async {
        let devices = FakeDevices(Self.both)
        network.state.withLock { $0.takes = false }
        let model = model(devices)
        let screen = await shown(model)
        await until("tries") { network[\.announced].count > 2 }
        #expect(!model.isReachable)
        network.state.withLock { $0.takes = true }
        await until("reachable") { model.isReachable }
        #expect(devices[\.listens] == 1)
        screen.cancel()
    }

    @Test func itSaysWhyNothingIsFound() async {
        let model = model(FakeDevices(Self.both))
        let screen = Task { await model.stay() }
        await until("looks") { network[\.isLooking] }
        #expect(model.sight == .looking)
        network.finds(.denied)
        await until("denied") { model.sight == .denied }
        network.finds(.services([.made("a neighbour's")]))
        await until("allowed") { model.sight == .looking }
        world.isLate = true
        await until("late") { model.sight == .nothing }
        world.networks = []
        await until("offline") { model.sight == .offline }
        screen.cancel()
    }

    @Test func aSyncFromHere() async {
        let devices = FakeDevices(Self.both) { device, ui in
            ui.started(peer: "Laptop", incoming: false)
            return .synced(peer: "Laptop", report: .made { $0.logins.added = 2 }, peerKey: device.key)
        }
        let model = model(devices)
        let screen = await shown(model)
        let changes = session.changes
        model.sync(with: "Laptop")
        #expect(model.sync == .running("Laptop"))
        await until("done") { !model.sync.isRunning }
        #expect(model.sync == .done("Laptop", .made { $0.logins.added = 2 }))
        #expect(session.changes == changes + 1, "the lists are read again")
        model.dismiss()
        #expect(model.sync == .idle)
        screen.cancel()
    }

    @Test func aSyncAnotherDeviceStarted() async {
        let devices = FakeDevices(Self.both)
        let model = model(devices)
        let screen = await shown(model)
        await until("listens") { devices[\.isListening] }
        let talk = devices.state.withLock { $0.talk }
        talk?.started(peer: "Laptop", incoming: true)
        await until("running") { model.sync == .running("Laptop") }
        talk?.ended(end: .synced(peer: "Laptop", report: .made(), peerKey: "Laptop"))
        await until("done") { model.sync == .done("Laptop", .made()) }
        screen.cancel()
    }

    @Test func aSyncTheLockCutOffIsSaid() async {
        let stopped = DispatchSemaphore(value: 0)
        let devices = FakeDevices(Self.both) { _, _ in
            stopped.wait()
            return .failed(peer: "Laptop", reason: .cancelled)
        }
        let model = model(devices)
        let screen = await shown(model)
        model.sync(with: "Laptop")
        model.leave()
        #expect(devices[\.cancels] == 1)
        await session.lock()
        screen.cancel()
        stopped.signal()
        await until("ended") { !model.sync.isRunning }
        #expect(model.sync == .failed(.syncing(.vaultLocked)))
        #expect(session.state == .locked)
    }

    /// The home of the vault, with a computer that has started a sync.
    private func syncing(_ devices: FakeDevices, _ session: VaultSession) async -> (VaultHome, Task<Void, Never>) {
        await session.refresh()
        let home = VaultHome(session: session, device: devices, discovery: network)
        let screen = Task { await home.devices.stay() }
        await until("listens") { devices[\.isListening] }
        devices.state.withLock { $0.talk }?.started(peer: "Laptop", incoming: true)
        await until("running") { home.devices.sync.isRunning }
        return (home, screen)
    }

    @Test func aRunningSyncKeepsTheVaultOpen() async {
        let clock = FakeClock()
        let session = VaultSession.made(vault, clock: clock)
        let devices = FakeDevices(Self.both)
        let (home, screen) = await syncing(devices, session)
        // The user decides something on the computer meanwhile.
        clock.passes(3600)
        _ = await home.lockIfIdle()
        #expect(session.state != .locked)
        devices.state.withLock { $0.talk }?.ended(end: .synced(peer: "Laptop", report: .made(), peerKey: "Laptop"))
        await until("done") { !home.devices.sync.isRunning }
        clock.passes(3600)
        _ = await home.lockIfIdle()
        #expect(session.state == .locked)
        screen.cancel()
    }

    @Test func leavingTheAppEndsASync() async {
        let session = VaultSession.made(vault)
        let devices = FakeDevices(Self.both)
        let (home, screen) = await syncing(devices, session)
        home.leave()
        #expect(devices[\.cancels] == 1)
        await until("locked") { session.state == .locked }
        screen.cancel()
    }

    /// The home of a vault that opened, with automatic syncs on.
    private func automatic(_ devices: FakeDevices, _ session: VaultSession) async -> VaultHome {
        let home = VaultHome(session: session, device: devices, discovery: network, isAuto: true)
        #expect(!home.auto.answers(), "locked")
        await session.refresh()
        return home
    }

    @Test func anOpenVaultSyncsByItself() async throws {
        let session = VaultSession.made(vault)
        let devices = FakeDevices(Self.both)
        let home = await automatic(devices, session)
        await until("looks") { network[\.isLooking] }
        #expect(home.auto.answers())
        try await session.change { _ in }
        #expect(devices[\.changes] == 1)
        // What a sync brings is no change of the user's.
        await session.synced(byUser: false)
        #expect(devices[\.changes] == 1 && network[\.looks] == 1)

        home.notices.show(.synced("Laptop", changes: 0, waits: true))
        home.leave()
        #expect(devices[\.cancels] == 1 && !home.auto.answers() && home.notices.current == nil)
        await until("looks no more") { !network[\.isLooking] }
    }

    @Test func noAutomaticSyncComesOverOneOnTheScreen() async {
        let session = VaultSession.made(vault)
        let devices = FakeDevices(Self.both)
        let home = await automatic(devices, session)
        let screen = Task { await home.devices.stay() }
        await until("listens") { devices[\.isListening] }
        let talk = devices.state.withLock { $0.talk }
        talk?.started(peer: "Laptop", incoming: true)
        await until("running") { home.devices.sync.isRunning }
        #expect(!home.auto.answers())
        talk?.ended(end: .synced(peer: "Laptop", report: .made(), peerKey: "Laptop"))
        await until("done") { !home.devices.sync.isRunning }
        #expect(!home.auto.answers(), "how it ended is still on the screen")
        home.devices.dismiss()
        #expect(home.auto.answers())

        // What the rows say of it may be another now.
        devices.state.withLock { $0.devices = [.made("iPhone", this: true), .made("Desktop")] }
        talk?.autoEnded(end: .failed(peer: "Laptop", reason: .timedOut))
        await until("reads the rows") { home.devices.devices.last?.name == "Desktop" }
        #expect(home.devices.sync == .idle && home.notices.current == nil)
        screen.cancel()
    }

    @Test func aSyncStartedHereWaitsForAnAutomaticOne() async {
        let tries = Mutex(0)
        let devices = FakeDevices(Self.both) { device, _ in
            let isBusy = tries.withLock { $0 += 1; return $0 < 3 }
            return isBusy
                ? .failed(peer: nil, reason: .busy)
                : .synced(peer: "Laptop", report: .made(), peerKey: device.key)
        }
        let model = model(devices)
        let screen = await shown(model)
        model.sync(with: "Laptop")
        for _ in 0..<2 {
            await until("waits") { time.left == [0.5] }
            #expect(model.sync.isRunning)
            time.passes(0.5)
        }
        await until("done") { model.sync == .done("Laptop", .made()) }

        // One the user gives up on ends at once.
        tries.withLock { $0 = 0 }
        model.dismiss()
        model.sync(with: "Laptop")
        await until("waits") { time.left == [0.5] }
        model.cancel()
        time.passes(0.5)
        await until("ended") { model.sync == .idle }
        #expect(tries.withLock { $0 } == 1)
        screen.cancel()
    }

    @Test func theOtherDevicesHearOfAChangeToThem() async throws {
        let session = VaultSession.made(vault)
        let devices = FakeDevices(Self.both)
        let home = await automatic(devices, session)
        await home.devices.rename("Work iPhone")
        #expect(devices[\.changes] == 1)
        #expect(await home.devices.remove(Self.both[1]) == nil)
        #expect(devices[\.changes] == 2)
        let question = LossQuestion(device: .made("Old phone"), by: .made("Laptop"))
        devices.state.withLock { $0.questions = [question] }
        _ = await home.devices.answer(question, .neither)
        #expect(devices[\.changes] == 3)
        home.leave()
    }

    @Test func theSwitchChangesWhatTheRowsSay() async {
        let devices = FakeDevices(Self.both)
        let model = model(devices)
        await session.refresh()
        model.turnAuto(true)
        #expect(model.auto.isOn && devices[\.isAuto])
        await until("reads the rows") { model.devices == Self.both }
        model.turnAuto(false)
        #expect(!model.auto.isOn && !devices[\.isAuto])
    }

    @Test func howOneEndedIsntShownOverTheNext() async {
        let devices = FakeDevices(Self.both)
        let model = model(devices)
        let screen = await shown(model)
        await until("listens") { devices[\.isListening] }
        let talk = devices.state.withLock { $0.talk }
        talk?.started(peer: "Laptop", incoming: true)
        await until("running") { model.sync == .running("Laptop") }
        // The next one starts while the lists are read again.
        await vault.beforeAnswering { @MainActor in
            talk?.started(peer: "Mac mini", incoming: true)
            await until("the next one") { model.sync == .running("Mac mini") }
        }
        let changes = session.changes
        talk?.ended(end: .failed(peer: "Laptop", reason: .broken))
        await until("read again") { session.changes > changes }
        for _ in 0..<20 { await Task.yield() }
        #expect(model.sync == .running("Mac mini"))
        screen.cancel()
    }

    @Test func aSyncTheUserCancelledIsNoFailure() async {
        let devices = FakeDevices(Self.both)
        let model = model(devices)
        let screen = await shown(model)
        model.sync(with: "Laptop")
        model.cancel()
        await until("ended") { !model.sync.isRunning }
        #expect(model.sync == .idle && devices[\.cancels] == 1)
        screen.cancel()
    }

    @Test func aDeviceThatDoesNotAnswerIsLookedForAgain() async {
        let devices = FakeDevices(Self.both) { _, _ in .failed(peer: nil, reason: .notReached) }
        let model = model(devices)
        let screen = await shown(model)
        let looks = network[\.looks]
        model.sync(with: "Laptop")
        await until("failed") { model.sync == .failed(.syncing(.notReached)) }
        await until("looks again") { network[\.looks] == looks + 1 }
        screen.cancel()
    }

    /// The user's other devices have a new recovery key: this vault goes over
    /// to it with the master password.
    @Test func aRecoveryKeyASyncBroughtWaitsForTheMasterPassword() async {
        let devices = FakeDevices(Self.both)
        let session = VaultSession.made(FakeVault(.locked), sync: devices)
        await session.refresh()
        devices.state.withLock { $0.hasNewerKey = true }
        #expect(await session.recover("ZZZZ-ZZZZ", "a new one", again: "a new one") == false)
        #expect(session.problem == .newerRecoveryKey && devices[\.master] == nil)
        #expect(await session.unlock("the master"))
        #expect(devices[\.master] == "the master")
        await session.lock()
        #expect(await session.recover(FakeVault.recoveryKey, "a new one", again: "a new one"))
        #expect(devices[\.master] == "a new one")
    }

    @Test func aNewNameIsKept() async {
        let devices = FakeDevices(Self.both)
        let model = model(devices)
        await model.rename(" Work iPhone ")
        #expect(devices[\.renamed] == [" Work iPhone "] && world.name == "Work iPhone")
    }

    @Test func aDeviceIsRemoved() async throws {
        let devices = FakeDevices(Self.both)
        let model = model(devices)
        let screen = await shown(model)
        let laptop = try #require(model.devices.last)
        #expect(await model.remove(laptop) == nil)
        #expect(devices[\.removed] == ["Laptop"])
        #expect(model.devices == [.made("iPhone", this: true)] && model.found.isEmpty && model.isAdded)

        // Another device was quicker.
        devices.state.withLock { $0.refusal = .notFound }
        #expect(await model.remove(laptop) == nil)
        devices.state.withLock { $0.refusal = .io }
        #expect(await model.remove(laptop) == .storage)
        screen.cancel()
    }

    @Test func anIPhoneRemovedElsewhereIsToldSo() async {
        let devices = FakeDevices([.made("Laptop")])
        let model = model(devices)
        #expect(model.isAdded, "nothing is known yet")
        let screen = Task { await model.stay() }
        await until("read") { model.loaded }
        #expect(!model.isAdded && devices[\.retired] == 0)

        // Added again, it removes what it was before.
        devices.state.withLock { $0.devices = Self.both }
        screen.cancel()
        await screen.value
        let again = Task { await model.stay() }
        await until("added") { model.isAdded && devices[\.retired] > 0 }
        again.cancel()
    }

    @Test func theSummaryNamesOnlyWhatChanged() {
        func words(_ lines: [LocalizedStringResource]) -> [String] {
            lines.map { line in
                var line = line
                line.locale = Locale(identifier: "en")
                return String(localized: line)
            }
        }
        #expect(words(SyncReport.made().here) == ["Nothing changed"])
        #expect(words(SyncReport.made().elsewhere) == ["Didn’t say what it changed."])
        #expect(words(SyncReport.made().notes).isEmpty)
        let report = SyncReport.made {
            $0.logins = Counts(added: 1, changed: 2, removed: 0)
            $0.shared.added = 1
            $0.folders.changed = 1
            $0.keysAdded = 3
            $0.conflicts = 1
            $0.deferred = 2
        }
        // The parts of a line are in the app's language already.
        let added = String(localized: "added: \(1)")
        let changed = { (count: Int) in String(localized: "changed: \(count)") }
        #expect(
            words(report.here) == [
                "Passwords — \(added), \(changed(2))", "Other items — \(added), \(changed(1))",
                "Server keys added: 3",
            ]
        )
        #expect(report.waits == 3 && report.notes.isEmpty)
    }
}
