import Foundation
import SshkmCore
import Testing

@testable import SSHKeyManager

/// Face ID over a vault, a Keychain and clocks that are made up.
@MainActor
struct DeviceUnlockTests {
    private let vault = FakeVault(.locked)
    private let keys = FakeKeys()
    private let file = UnlockFile.made()
    private let clock = FakeClock()

    /// The app as it starts.
    private func started() async -> VaultSession {
        let session = VaultSession.made(vault, keys: keys, file: file, clock: clock)
        await session.refresh()
        return session
    }

    /// Opened with the master password, and Face ID turned on.
    private func turnedOn() async -> VaultSession {
        let session = await started()
        #expect(await session.unlock("yes"))
        #expect(await session.setDeviceUnlock(true) == nil)
        return session
    }

    @Test func itIsOfferedUntilTheUserAnswers() async {
        let session = await started()
        #expect(!session.device.offered)
        #expect(await session.unlock("yes"))
        #expect(session.device.offered)
        #expect(session.device.status == .off)

        session.device.decline()
        #expect(!session.device.offered)
        await session.lock()
        #expect(await session.unlock("yes"))
        #expect(!session.device.offered)
        let again = await started()
        #expect(await again.unlock("yes"))
        #expect(!again.device.offered)
    }

    @Test(arguments: [Biometry.State.notSetUp, .denied])
    func itIsNotOfferedWhereItCantWork(state: Biometry.State) async {
        keys.state.withLock { $0.biometry?.state = state }
        let session = await started()
        #expect(await session.unlock("yes"))
        #expect(!session.device.offered)
    }

    @Test func turnedOnItOpensTheVaultAlsoInAnAppStartedAnew() async {
        let session = await turnedOn()
        #expect(session.device.isOn)
        #expect(!session.device.offered)
        await session.lock()
        #expect(session.device.status == .ready)
        await session.unlockWithDevice()
        #expect(session.state == .unlocked(VaultContents()))

        await session.lock()
        let again = await started()
        #expect(again.device.status == .ready)
        await again.unlockOnReturn()
        #expect(again.state == .unlocked(VaultContents()))
    }

    @Test func theOpenVaultsUserConfirmsWithEither() async throws {
        let session = await turnedOn()
        // Their yes goes on to what they confirm.
        #expect(try await session.confirmWithDevice("Do it") { $0.isDeviceKey })
        #expect(try await session.confirm("yes") { !$0.isDeviceKey })
        #expect(session.state == .unlocked(VaultContents()))

        await vault.fail(.wrongPassphrase)
        await #expect(throws: CoreError.self) { try await session.confirm("no") { _ in } }
        await vault.fail(nil)
        keys.state.withLock { $0.refusal = .cancelled }
        await #expect(throws: DeviceKeyError.cancelled) { try await session.confirmWithDevice("Do it") { _ in } }
        keys.state.withLock { $0.refusal = nil }

        // The master password comes first after a restart.
        clock.restarts()
        await #expect(throws: DeviceKeyError.cancelled) { try await session.confirmWithDevice("Do it") { _ in } }
        #expect(session.device.status == .afterRestart)
    }

    @Test func aRefusedFaceTurnsNothingOn() async {
        let session = await started()
        #expect(await session.unlock("yes"))
        keys.state.withLock { $0.refusal = .cancelled }
        #expect(await session.setDeviceUnlock(true) == nil)
        #expect(!session.device.isOn)
        #expect(session.device.offered)
        #expect(await vault.slots.isEmpty)
        keys.state.withLock { $0.refusal = .failed(.face) }
        #expect(await session.setDeviceUnlock(true) == .faceFailed("Face ID"))
    }

    /// A slot whose key nobody has would stay in the vault for nothing.
    @Test func aKeyThatCantBeKeptLeavesNoSlot() async {
        keys.state.withLock { $0.full = true }
        let session = await started()
        #expect(await session.unlock("yes"))
        #expect(await session.setDeviceUnlock(true) != nil)
        #expect(!session.device.isOn)
        #expect(await vault.slots.isEmpty)
    }

    /// Nor would it be found again without the record of it.
    @Test func aRecordThatCantBeKeptLeavesNeitherSlotNorKey() async {
        let nowhere = UnlockFile(url: .temporaryDirectory.appending(path: "no such folder/\(UUID()).json"))
        let session = VaultSession.made(vault, keys: keys, file: nowhere, clock: clock)
        #expect(await session.unlock("yes"))
        #expect(await session.setDeviceUnlock(true) == .other)
        #expect(!session.device.isOn)
        #expect(await vault.slots.isEmpty)
        #expect(keys.state.withLock { $0.kept.isEmpty })
    }

    @Test func turnedOffItLeavesNothing() async {
        let session = await turnedOn()
        #expect(await session.setDeviceUnlock(false) == nil)
        #expect(!session.device.isOn)
        #expect(await vault.slots.isEmpty)
        #expect(keys.state.withLock { $0.kept.isEmpty })
        await session.lock()
        #expect(session.device.status == .off)
        // The user knows of it by now.
        #expect(await session.unlock("yes"))
        #expect(!session.device.offered)
    }

    @Test func theMasterPasswordComesFirstAfterARestart() async {
        let session = await turnedOn()
        await session.lock()
        clock.restarts()
        let again = await started()
        #expect(again.device.status == .afterRestart)
        let asked = keys.state.withLock { $0.asked }
        await again.unlockWithDevice()
        #expect(again.state == .locked)
        #expect(keys.state.withLock { $0.asked } == asked)

        #expect(await again.unlock("yes"))
        await again.lock()
        #expect(again.device.status == .ready)
    }

    @Test func theMasterPasswordComesFirstOnceAWeek() async {
        let session = await turnedOn()
        for _ in 1...6 {
            clock.passes(24 * 3600)
            await session.lock()
            await session.unlockWithDevice()
            #expect(session.state == .unlocked(VaultContents()))
        }
        clock.passes(24 * 3600)
        await session.lock()
        #expect(session.device.status == .weekly)
        await session.unlockWithDevice()
        #expect(session.state == .locked)
    }

    @Test func anotherFaceTurnsItOffAndSaysSo() async {
        let session = await turnedOn()
        await session.lock()
        keys.state.withLock {
            $0.kept = [:]
            $0.biometry?.enrolment = Data([2])
        }
        await session.unlockWithDevice()
        #expect(session.state == .locked)
        #expect(session.problem == nil)
        #expect(session.device.status == .changed)
        #expect(await started().device.status == .changed)

        // The master password says it was seen, and the dead slot goes.
        #expect(await session.unlock("yes"))
        #expect(session.device.offered)
        #expect(await vault.slots.isEmpty)
        await session.lock()
        #expect(session.device.status == .off)
    }

    @Test func aKeyGoneForAnotherReasonIsNoOtherFace() async {
        let session = await turnedOn()
        await session.lock()
        keys.state.withLock { $0.kept = [:] }
        await session.unlockWithDevice()
        #expect(session.device.status == .gone)
    }

    /// As after a change of the recovery key on a computer.
    @Test func aSlotThatIsGoneTurnsItOff() async {
        let session = await turnedOn()
        await vault.has(slots: [:])
        await session.lock()
        #expect(session.device.status == .gone)
        #expect(!session.device.isOn)
    }

    @Test func aSlotOfAnotherKeyTurnsItOff() async {
        let session = await turnedOn()
        await vault.has(slots: ["slot 1": Data(repeating: 9, count: 32)])
        await session.lock()
        await session.unlockWithDevice()
        #expect(session.device.status == .gone)
        #expect(session.problem == nil)
    }

    /// What may pass leaves it on.
    @Test func aFailureThatMayPassLeavesItOn() async {
        let session = await turnedOn()
        await session.lock()
        keys.state.withLock { $0.refusal = .lockedOut(.face) }
        await session.unlockWithDevice()
        #expect(session.problem == .faceLockedOut("Face ID"))
        #expect(session.device.status == .ready)

        keys.state.withLock { $0.refusal = .cancelled }
        await session.unlockWithDevice()
        #expect(session.problem == nil)
        #expect(session.device.status == .ready)

        keys.state.withLock { $0.refusal = nil }
        await session.unlockWithDevice()
        #expect(session.state == .unlocked(VaultContents()))
    }

    /// Key slots made anew, as with the recovery key: the old key opens none.
    @Test func newKeySlotsStartWithoutIt() async {
        let session = await turnedOn()
        await vault.moved(to: "elsewhere")
        await vault.has(slots: [:])
        await session.lock()
        #expect(session.device.status == .off)
        #expect(await session.unlock("yes"))
        #expect(keys.state.withLock { $0.kept.isEmpty })
    }

    @Test func aFileThatCantBeReadNowIsNotWrittenOver() async throws {
        // A folder can't be read as a file, and is no missing one.
        try FileManager.default.createDirectory(at: file.url, withIntermediateDirectories: true)
        #expect(throws: (any Error).self) { try file.load() }
        let session = await started()
        #expect(await session.unlock("yes"))
        #expect(await session.setDeviceUnlock(true) == .other)

        try FileManager.default.removeItem(at: file.url)
        await session.lock()
        #expect(await session.unlock("yes"))
        #expect(await session.setDeviceUnlock(true) == nil)
        #expect(try file.load().link?.slot == "slot 1")
    }

    /// The key and its slot are all there is of it then, and must stay.
    @Test func itOutlivesAFileThatCantBeReadNow() async throws {
        _ = await turnedOn()
        let slots = await vault.slots
        let kept = keys.state.withLock { $0.kept }
        let aside = file.url.appendingPathExtension("aside")
        try FileManager.default.moveItem(at: file.url, to: aside)
        try FileManager.default.createDirectory(at: file.url, withIntermediateDirectories: true)

        let session = await started()
        #expect(await session.unlock("yes"))
        #expect(!session.device.offered)
        #expect(await session.setDeviceUnlock(true) == .other)
        #expect(await vault.slots == slots)
        #expect(keys.state.withLock { $0.kept } == kept)

        try FileManager.default.removeItem(at: file.url)
        try FileManager.default.moveItem(at: aside, to: file.url)
        await session.lock()
        #expect(session.device.status == .ready)
        await session.unlockWithDevice()
        #expect(session.state == .unlocked(VaultContents()))
    }

    @Test func theClocksTellARestartFromAWeek() {
        let typed = Moment(wall: 1_000_000, uptime: 5000)
        func gap(_ wall: TimeInterval, _ uptime: TimeInterval) -> Moment.Gap {
            typed.gap(to: Moment(wall: 1_000_000 + wall, uptime: uptime))
        }
        #expect(gap(60, 5060) == .short)
        // iOS sets the clock right by a little.
        #expect(gap(64, 5060) == .short)
        #expect(gap(7 * 86400, 5000 + 7 * 86400) == .week)
        #expect(gap(60, 10) == .restart)
        // Longer on since the restart than it was before it.
        #expect(gap(90000, 86400) == .restart)
        // The user moved the clock.
        #expect(gap(-86400, 5060) == .restart)
        #expect(typed.gap(to: typed) == .short)
        let now = Moment.now()
        #expect(now.gap(to: .now()) == .short)
    }
}

extension Authorization {
    fileprivate var isDeviceKey: Bool { if case .deviceKey = self { true } else { false } }
}
