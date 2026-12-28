import Foundation
import SshkmCore
import Synchronization
import Testing

@testable import SSHKeyManager

/// Syncing by itself: when it looks, whom it makes way for, and what it says.
@MainActor
struct AutoSyncTests {
    @MainActor
    final class World {
        var told: [Notice] = []
        var kept: [Bool] = []
    }

    private let world = World()
    private let network = FakeNetwork()
    private let time = FakeTime()
    private let clock = FakeClock()
    private let vault = FakeVault(.unlocked)
    private let session: VaultSession

    init() { session = VaultSession.made(vault, clock: clock) }

    private func auto(_ devices: FakeDevices, isOn: Bool = true) -> AutoSync {
        devices.state.withLock { $0.known = ["laptop's": "Laptop", "desktop's": "Desktop"] }
        return AutoSync(
            bridge: devices, session: session, discovery: network, isOn: isOn, keep: { [world] in world.kept.append($0) },
            now: { [time] in time.now }, pause: { [time] in await time.pause($0) }, tell: { [world] in world.told.append($0) }
        )
    }

    private func until(_ what: Comment, _ reached: () -> Bool) async {
        for _ in 0..<500 where !reached() { try? await Task.sleep(for: .milliseconds(10)) }
        #expect(reached(), what)
    }

    /// Long enough for what shouldn't happen. What should takes as long as it
    /// takes: `until` waits for that.
    private func moment() async { try? await Task.sleep(for: .milliseconds(60)) }

    /// It looks, and rests for as long as `left` says.
    private func rests(_ left: TimeInterval) async {
        await until("rests for \(left) s") { network[\.isLooking] && time.left == [left] }
    }

    /// The laptop is found, with all its addresses.
    private func findsTheLaptop() async {
        network.finds(.services([.made("laptop's")]))
        await until("waits for more addresses") { time.left == [1] }
        time.passes(1)
    }

    /// A sync that another device started ends, and the app is done with it.
    private func ends(_ auto: AutoSync, _ end: SyncEnd) async {
        var isDone = false
        auto.ended = { isDone = true }
        #expect(auto.answers())
        auto.answered(end)
        await until("is done with it") { isDone }
    }

    private nonisolated static func synced(_ change: @Sendable (inout SyncReport) -> Void = { _ in }) -> SyncEnd {
        .synced(peer: "Laptop", report: .made(change), peerKey: "Laptop")
    }

    /// Syncs that go on until the test ends them.
    private final class Going: Sendable {
        let over = DispatchSemaphore(value: 0)
        let isOn = Mutex(false)
        func go() {
            isOn.withLock { $0 = true }
            over.wait()
            isOn.withLock { $0 = false }
        }
    }

    // MARK: When it looks

    @Test func openingTheVaultLooksForHalfAMinute() async {
        let devices = FakeDevices()
        let auto = auto(devices)
        auto.opened()
        await rests(30)
        network.finds(.services([.made("laptop's"), .made("a neighbour's")]))
        await until("knows the laptop") { devices[\.present].last == ["Laptop"] }
        await rests(30)
        time.passes(29)
        await moment()
        #expect(network[\.isLooking])
        time.passes(1)
        await until("stops") { !network[\.isLooking] && devices[\.present].last == [] }
        #expect(network[\.looks] == 1 && devices[\.synced].isEmpty && world.told.isEmpty)
    }

    @Test func itSyncsWithEachThatIsDueOneAtATime() async {
        let going = Going()
        let devices = FakeDevices { _, _ in
            going.go()
            return Self.synced()
        }
        devices.state.withLock { $0.due = ["Laptop", "Desktop"] }
        let auto = auto(devices)
        auto.opened()
        await rests(30)
        network.finds(.services([.made("laptop's"), .made("desktop's")]))
        await until("waits for more addresses") { time.left == [1] }
        time.passes(1)
        await until("the first") { devices[\.synced] == ["Laptop"] && going.isOn.withLock { $0 } }
        await moment()
        #expect(devices[\.synced] == ["Laptop"])
        going.over.signal()
        await until("the second") { devices[\.synced] == ["Laptop", "Desktop"] }
        going.over.signal()
        await rests(29)
    }

    @Test func aDeviceIsDialledOnceItsAddressesAreThere() async {
        let dialled = Mutex<[String]>([])
        let devices = FakeDevices { device, _ in
            dialled.withLock { $0 = device.addresses }
            return Self.synced()
        }
        devices.state.withLock { $0.due = ["Laptop"] }
        let auto = auto(devices)
        auto.opened()
        await rests(30)
        var laptop = FoundService.made("laptop's")
        laptop.addresses = ["::1"]
        network.finds(.services([laptop]))
        await until("waits for more") { time.left == [1] }
        time.passes(0.9)
        laptop.addresses = ["::1", "192.0.2.7"]
        network.finds(.services([laptop]))
        await until("waits anew") { time.left == [1] }
        #expect(devices[\.begun] == 0)
        time.passes(1)
        await until("syncs") { dialled.withLock { $0 } == ["::1", "192.0.2.7"] }
    }

    @Test func aChangeIsSentOnceNoMoreCome() async {
        let devices = FakeDevices()
        let auto = auto(devices)
        auto.opened()
        await rests(30)
        time.passes(30)
        await until("stops") { !network[\.isLooking] }

        auto.changed()
        #expect(devices[\.changes] == 1, "the core hears of it at once")
        await until("waits") { time.left == [15] }
        time.passes(10)
        auto.changed()
        await until("waits anew") { time.left == [15] }
        time.passes(14)
        await moment()
        #expect(network[\.looks] == 1)
        time.passes(1)
        await rests(30)
        #expect(network[\.looks] == 2)
    }

    @Test func itWaitsForADeviceThatIsDueSoon() async {
        let devices = FakeDevices()
        devices.state.withLock { $0.after = 100 }
        let auto = auto(devices)
        auto.opened()
        await rests(100)
        time.passes(99)
        await moment()
        #expect(network[\.isLooking])
        devices.state.withLock { $0.after = nil }
        time.passes(1)
        await rests(1)
        time.passes(1)
        await until("stops") { !network[\.isLooking] }
    }

    @Test func itDoesntWaitForOneThatIsDueMuchLater() async {
        let devices = FakeDevices()
        devices.state.withLock { $0.after = 121 }
        let auto = auto(devices)
        auto.opened()
        await rests(30)
        time.passes(30)
        await until("stops") { !network[\.isLooking] }
    }

    @Test func aLockEndsItAndTheNextOpeningStartsAfresh() async {
        let going = Going()
        let devices = FakeDevices { _, _ in
            going.go()
            return .failed(peer: "Laptop", reason: .cancelled)
        }
        devices.state.withLock { $0.due = ["Laptop"] }
        let auto = auto(devices)
        auto.opened()
        await rests(30)
        await findsTheLaptop()
        await until("syncs") { going.isOn.withLock { $0 } }
        auto.closed()
        #expect(devices[\.cancels] == 1)
        await until("looks no more") { !network[\.isLooking] }
        // Opened before that sync has ended: one look at a time.
        auto.opened()
        await moment()
        #expect(network[\.looks] == 1)
        going.over.signal()
        await rests(30)
        #expect(network[\.looks] == 2)
        #expect(auto.isLooking, "the end of the first is not its own")
        auto.closed()
        #expect(devices[\.cancels] == 1, "nothing to cancel")
        await until("stops") { !network[\.isLooking] && devices[\.present].last == [] }
    }

    @Test func aLockForgetsTheWaitAfterAChange() async {
        let devices = FakeDevices()
        let auto = auto(devices)
        auto.opened()
        await rests(30)
        auto.changed()
        await until("waits") { time.left == [15, 30] }
        auto.closed()
        await until("stops") { time.left.isEmpty }
        time.passes(60)
        await moment()
        #expect(network[\.looks] == 1 && !network[\.isLooking])
    }

    // MARK: The switch

    @Test func offItDoesNothing() async {
        let devices = FakeDevices()
        let auto = auto(devices, isOn: false)
        auto.opened()
        auto.changed()
        await moment()
        #expect(network[\.looks] == 0 && time.left.isEmpty && devices[\.changes] == 0)
        #expect(!auto.answers())
    }

    @Test func turningItOnStartsNothingAtOnce() async {
        let devices = FakeDevices()
        let auto = auto(devices, isOn: false)
        auto.opened()
        auto.turn(true)
        await moment()
        #expect(auto.isOn && world.kept == [true] && devices[\.isAuto])
        #expect(network[\.looks] == 0)
        auto.changed()
        await until("waits") { time.left == [15] }
        time.passes(15)
        await rests(30)
    }

    @Test func turningItOffEndsWhatGoesOn() async {
        let going = Going()
        let devices = FakeDevices { _, _ in
            going.go()
            return .failed(peer: "Laptop", reason: .cancelled)
        }
        devices.state.withLock { $0.due = ["Laptop"] }
        let auto = auto(devices)
        auto.opened()
        await rests(30)
        await findsTheLaptop()
        await until("syncs") { going.isOn.withLock { $0 } }
        auto.turn(false)
        #expect(world.kept == [false] && !devices[\.isAuto] && devices[\.cancels] == 1)
        going.over.signal()
        await until("stops") { !network[\.isLooking] }
        #expect(world.told.isEmpty)
    }

    // MARK: Whom it makes way for

    @Test func nothingStartsOverWhatTheUserIsAt() async {
        let devices = FakeDevices { _, _ in Self.synced() }
        devices.state.withLock { $0.due = ["Laptop"] }
        let auto = auto(devices)
        auto.hold(.sync, true)
        auto.opened()
        await moment()
        #expect(network[\.looks] == 0)
        auto.hold(.code, true)
        auto.hold(.sync, false)
        await moment()
        #expect(network[\.looks] == 0, "one more to wait for")
        auto.hold(.code, false)
        await rests(30)

        // Held once it looks, it looks on, but starts nothing.
        auto.hold(.sync, true)
        network.finds(.services([.made("laptop's")]))
        await until("knows the laptop") { devices[\.present].last == ["Laptop"] }
        await moment()
        #expect(devices[\.begun] == 0)
        time.passes(1)
        auto.hold(.sync, false)
        await until("syncs") { devices[\.synced] == ["Laptop"] }
    }

    /// The search for devices takes a moment to end, and the hold may end just
    /// then.
    @Test(arguments: [false, true]) func aLookThatEndedWhileHeldComesAgain(meanwhile: Bool) async {
        let devices = FakeDevices()
        let auto = auto(devices)
        auto.opened()
        await rests(30)
        devices.recognizing.close()
        network.finds(.services([.made("laptop's")]))
        await until("finds something") { devices.recognizing.isHolding }
        auto.hold(.sync, true)
        time.passes(30)
        await until("syncs no more") { !auto.isLooking }
        #expect(network[\.isLooking], "the search isn't over")
        if meanwhile { auto.hold(.sync, false) }
        devices.recognizing.open()
        if !meanwhile {
            await until("stops") { !network[\.isLooking] }
            auto.hold(.sync, false)
        }
        await rests(30)
        #expect(network[\.looks] == 2)
    }

    /// It was held for as long as it looked, but for its last step.
    @Test func aHoldThatEndsJustBeforeTheLookLosesNothing() async {
        let devices = FakeDevices()
        let auto = auto(devices)
        auto.opened()
        await rests(30)
        devices.presenting.close()
        auto.hold(.sync, true)
        time.passes(30)
        await until("asks for the last time") { devices.presenting.isHolding }
        auto.hold(.sync, false)
        devices.presenting.open()
        await rests(30)
    }

    @Test func aCodeEndsASyncButAnotherSyncDoesnt() async {
        let going = Going()
        let devices = FakeDevices { _, _ in
            going.go()
            return Self.synced()
        }
        devices.state.withLock { $0.due = ["Laptop"] }
        let auto = auto(devices)
        auto.opened()
        await rests(30)
        await findsTheLaptop()
        await until("syncs") { going.isOn.withLock { $0 } }
        auto.hold(.sync, true)
        #expect(devices[\.cancels] == 0)
        auto.hold(.code, true)
        #expect(devices[\.cancels] == 1)
        going.over.signal()
        auto.closed()
    }

    @Test func aSyncOfTheUsersWaitsForItsTurn() async throws {
        let devices = FakeDevices()
        let auto = auto(devices)
        var tries = 0
        let sync = Task {
            try await auto.makingWay(unless: { false }) {
                tries += 1
                return tries < 3 ? .failed(peer: nil, reason: .busy) : Self.synced()
            }
        }
        for _ in 0..<2 {
            await until("waits") { time.left == [0.5] }
            time.passes(0.5)
        }
        #expect(try await sync.value == Self.synced())
        #expect(tries == 3 && devices[\.cancels] == 0)
    }

    @Test func aSyncOfTheUsersStopsOneThatTakesTooLong() async throws {
        let devices = FakeDevices()
        let auto = auto(devices)
        let sync = Task { try await auto.makingWay(unless: { false }) { .failed(peer: nil, reason: .busy) } }
        await until("waits") { time.left == [0.5] }
        time.passes(119)
        await until("waits on") { time.left == [0.5] }
        #expect(devices[\.cancels] == 0)
        time.passes(1)
        await until("stops it") { devices[\.cancels] == 1 }
        await until("waits for that") { time.left == [0.5] }
        time.passes(14)
        await until("still does") { time.left == [0.5] }
        time.passes(1)
        #expect(try await sync.value == .failed(peer: nil, reason: .busy))
        #expect(devices[\.cancels] == 1)
    }

    @Test func aSyncTheUserCancelledWaitsNoMore() async throws {
        let auto = auto(FakeDevices())
        var isOver = false
        var tries = 0
        let sync = Task {
            try await auto.makingWay(unless: { isOver }) {
                tries += 1
                return .failed(peer: nil, reason: .busy)
            }
        }
        await until("waits") { time.left == [0.5] }
        isOver = true
        time.passes(0.5)
        #expect(try await sync.value == .failed(peer: nil, reason: .cancelled))
        #expect(tries == 1)
    }

    // MARK: Those another device starts

    @Test func itTakesOneOnlyWhileNothingIsInTheWay() async {
        let devices = FakeDevices()
        let auto = auto(devices)
        #expect(!auto.answers(), "locked")
        auto.opened()
        auto.hold(.sync, true)
        #expect(!auto.answers(), "a sync is on the screen")
        auto.hold(.sync, false)
        #expect(auto.answers())
        auto.closed()
        #expect(devices[\.cancels] == 1, "a lock ends it")
        #expect(!auto.answers())
    }

    @Test func oneThatEndedIsToldOfAndNotCancelled() async {
        let devices = FakeDevices()
        let auto = auto(devices)
        auto.opened()
        #expect(auto.answers())
        auto.answered(Self.synced { $0.logins.added = 1 })
        await until("told") { world.told == [.synced("Laptop", changes: 1, waits: false)] }
        auto.closed()
        #expect(devices[\.cancels] == 0)
    }

    /// The core asks on its own thread.
    @Test func theCoreHearsTheAnswerAtOnce() async {
        let talk = SyncTalk(takes: { true }) { _ in }
        let not = SyncTalk { _ in }
        let answers = await withCheckedContinuation { said in
            DispatchQueue.global().async { said.resume(returning: [talk.takesAuto(), not.takesAuto()]) }
        }
        #expect(answers == [true, false])
    }

    // MARK: What it says

    @Test func whatItChangedShowsAndIsntUse() async {
        let devices = FakeDevices { _, _ in Self.synced { $0.logins.changed = 2; $0.keysAdded = 1 } }
        devices.state.withLock { $0.due = ["Laptop"] }
        let auto = auto(devices)
        await session.refresh()
        let changes = session.changes
        clock.passes(50)
        auto.opened()
        await rests(30)
        await findsTheLaptop()
        await until("told") { world.told == [.synced("Laptop", changes: 3, waits: false)] }
        #expect(session.changes == changes + 1, "the lists are read again")
        clock.passes(10)
        _ = await session.lockIfIdle()
        #expect(session.state == .locked, "a minute without the user")
    }

    @Test func whatWaitsIsSaidOnceUntilTheLock() async {
        let auto = auto(FakeDevices())
        auto.opened()
        func ends(_ change: @Sendable (inout SyncReport) -> Void = { _ in }) async {
            await self.ends(auto, Self.synced(change))
        }
        await ends { $0.conflicts = 1 }
        #expect(world.told == [.synced("Laptop", changes: 0, waits: true)])
        await ends { $0.deferred = 2 }
        #expect(world.told.count == 1)
        // What it changes is worth a word each time.
        await ends { $0.deferred = 2; $0.hosts.removed = 1 }
        #expect(world.told.last == .synced("Laptop", changes: 1, waits: false))
        await ends()
        #expect(world.told.count == 2, "nothing to say")

        auto.closed()
        auto.opened()
        await ends { $0.conflicts = 1 }
        #expect(world.told.last == .synced("Laptop", changes: 0, waits: true) && world.told.count == 3)
    }

    @Test func whatFailedIsntSaid() async {
        let auto = auto(FakeDevices())
        auto.opened()
        await ends(auto, .failed(peer: "Laptop", reason: .timedOut))
        #expect(world.told.isEmpty)
    }

    @Test func aQuestionAboutALostDeviceIsSaidOnce() async {
        let question = LossQuestion(device: .made("Old phone"), by: .made("Laptop"))
        let devices = FakeDevices()
        devices.state.withLock { $0.questions = [question] }
        let auto = auto(devices)
        auto.opened()
        for _ in 0..<2 {
            await ends(auto, .failed(peer: "Laptop", reason: .lossAsked))
            #expect(world.told == [.asksLoss(by: "Laptop", "Old phone")])
        }
    }

    @Test func nothingIsSaidOnceTheVaultIsLocked() async {
        let auto = auto(FakeDevices())
        var isDone = false
        auto.ended = { isDone = true }
        auto.opened()
        #expect(auto.answers())
        auto.closed()
        auto.answered(Self.synced { $0.logins.added = 1 })
        await until("is done with it") { isDone }
        #expect(world.told.isEmpty)
    }

    @Test func theNoticesSayIt() {
        let bundle = Bundle.main.preferredLocalizations.first
        guard bundle == "en" else { return }
        #expect(Notice.synced("Laptop", changes: 1, waits: false).text == "Synced with Laptop: 1\u{a0}change")
        #expect(
            Notice.synced("Laptop", changes: 3, waits: true).text
                == "Synced with Laptop: 3\u{a0}changes\nMore changes wait for you in My devices"
        )
        #expect(
            Notice.synced("Laptop", changes: 0, waits: true).text == "Changes from Laptop wait for you in My devices"
        )
        #expect(Notice.synced("Laptop", changes: 0, waits: true).opensDevices)
        #expect(!Notice.synced("Laptop", changes: 1, waits: false).opensDevices)
    }
}
