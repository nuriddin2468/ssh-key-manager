import Foundation
import Observation
import SshkmCore

/// Where the vault stands, as the app shows it.
enum VaultState: Equatable {
    case loading
    /// No vault: it comes from a computer.
    case missing
    /// A vault came; this iPhone's master password is next.
    case received
    case locked
    case unlocked(VaultContents)
    /// The vault's files can't be read.
    case failed(Problem)
}

/// The vault as the app's screens see it. It holds no password: a screen
/// hands one over and forgets it.
@MainActor
@Observable
final class VaultSession {
    private(set) var state: VaultState = .loading
    private(set) var busy = false
    /// What went wrong with the last thing the user asked for.
    private(set) var problem: Problem?
    /// Counts the changes saved: what a screen has read is old then.
    private(set) var changes = 0
    /// Goes up when nobody has used the app for `lockAfter`: a password typed
    /// and left on a locked screen goes then.
    private(set) var idles = 0

    let device: DeviceUnlock
    private let vault: any VaultBridge
    /// Counts the locks. What opens the vault takes a while, and the app may
    /// leave the screen meanwhile: the vault then stays locked.
    private var locks = 0
    /// Whether Face ID opens the vault by itself when the app comes to the
    /// screen: not after the user locked it, nor after a while without use,
    /// or a glance at an iPhone on the desk would open it again and again.
    private var opensOnReturn = true
    private var lastUse: TimeInterval
    private let now: () -> Moment
    private let lockAfter: () -> LockAfter

    init(
        vault: any VaultBridge, device: DeviceUnlock, now: @escaping () -> Moment = Moment.now,
        lockAfter: @escaping () -> LockAfter = { .chosen }
    ) {
        self.vault = vault
        self.device = device
        self.now = now
        self.lockAfter = lockAfter
        lastUse = now().uptime
    }

    func refresh() async {
        await settle()
    }

    /// Sets this iPhone's master password for the vault that came, and opens
    /// it. `false` if it didn't.
    func setMasterPassword(_ master: String, again: String) async -> Bool {
        if master.isEmpty {
            problem = .emptyMaster
            return false
        }
        if master != again {
            problem = .mismatch
            return false
        }
        return await run(typed: true) { try await $0.setMasterPassword(master) }
    }

    /// Opens the vault. `false` if it didn't.
    func unlock(_ master: String) async -> Bool {
        if master.isEmpty {
            problem = .emptyMaster
            return false
        }
        return await run(typed: true) { try await $0.unlock(master) }
    }

    /// What came of asking for the face or finger.
    enum Outcome { case opened, refused, notAsked }

    /// Opens the vault with Face ID or Touch ID.
    @discardableResult
    func unlockWithDevice() async -> Outcome {
        opensOnReturn = false
        return await run { [device] in try await device.unlock($0) } ? .opened : .refused
    }

    /// The locked app is on the screen, just started or come back to.
    @discardableResult
    func unlockOnReturn() async -> Outcome {
        device.update()
        guard opensOnReturn, !busy, state == .locked, device.status == .ready else { return .notAsked }
        return await unlockWithDevice()
    }

    /// Turns Face ID or Touch ID on or off for the open vault, and says what
    /// went wrong, if anything did.
    func setDeviceUnlock(_ on: Bool) async -> Problem? {
        do {
            if on { try await device.turnOn(vault) } else { try await device.turnOff(vault) }
            return nil
        } catch {
            return .telling(error)
        }
    }

    func lock() async {
        opensOnReturn = false
        await close().value
    }

    /// Locks as the app leaves the screen.
    func lockInBackground() {
        opensOnReturn = true
        close()
    }

    /// What the vault showed goes at once; the task ends when the core has
    /// dropped the vault too.
    @discardableResult
    private func close() -> Task<Void, Never> {
        locks += 1
        problem = nil
        if case .unlocked = state { state = .locked }
        return Task {
            await vault.lock()
            await settle()
        }
    }

    /// The user did something in the app.
    func used() {
        lastUse = now().uptime
    }

    /// Locks the vault each time nobody has used the app for `lockAfter`. Runs
    /// while the app is on the screen.
    func lockWhenIdle() async {
        while !Task.isCancelled {
            let left = await lockIfIdle()
            // The user may choose a shorter time meanwhile.
            try? await Task.sleep(for: .seconds(min(left, 5)))
        }
    }

    /// Locks if it is time to, and says when to look again.
    func lockIfIdle() async -> TimeInterval {
        let after = TimeInterval(lockAfter().rawValue)
        let left = lastUse + after - now().uptime
        if left > 0 { return left }
        used()
        idles += 1
        if case .unlocked = state { await lock() }
        return after
    }

    func clearProblem() {
        problem = nil
    }

    /// Asks the open vault for something.
    func read<T: Sendable>(_ work: @Sendable (any VaultBridge) async throws -> T) async throws -> T {
        try await work(vault)
    }

    /// Changes the open vault. Once this returns, the change is saved and the
    /// list is new.
    func change<T: Sendable>(_ work: @Sendable (any VaultBridge) async throws -> T) async throws -> T {
        let result = try await work(vault)
        await settle()
        changes += 1
        return result
    }

    #if DEBUG
        /// A made-up vault, received as if a computer had sent it.
        func receiveTestVault() async {
            _ = await run { try await $0.receiveTestVault() }
        }
    #endif

    /// `typed`: what opens the vault is its master password.
    private func run(typed: Bool = false, _ work: (any VaultBridge) async throws -> Void) async -> Bool {
        guard !busy else { return false }
        busy = true
        problem = nil
        defer { busy = false }
        let before = locks
        do {
            try await work(vault)
        } catch {
            problem = .telling(error)
            return false
        }
        used()
        if locks != before { await vault.lock() }
        await settle()
        if typed { await device.masterTyped(vault) }
        return true
    }

    /// Reads where the vault stands. If a lock comes meanwhile, what was read
    /// is of the vault before it, and so is a failure: `lock()` reads again.
    private func settle() async {
        let before = locks
        do {
            let info = try await vault.info()
            device.refresh(info)
            switch info.status {
            case .missing: state = .missing
            case .received: state = .received
            case .locked: state = .locked
            case .unlocked:
                let contents = VaultContents(logins: try await vault.logins(), projects: try await vault.projects())
                if locks == before { state = .unlocked(contents) }
            }
        } catch {
            if locks == before { state = .failed(Problem(error)) }
        }
    }
}
