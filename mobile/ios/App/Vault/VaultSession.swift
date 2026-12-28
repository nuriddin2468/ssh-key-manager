import Foundation
import Observation
import SshkmCore

/// Where the vault stands, as the app shows it.
enum VaultState: Equatable {
    case loading
    /// No vault: it is made here, or comes from a computer.
    case missing
    /// A vault came; this iPhone's master password is next.
    case received(ReceivedVault)
    case locked
    case unlocked(VaultContents)
    /// The vault's files can't be read.
    case failed(Problem)
}

/// The vault as the app's screens see it. It holds no password: a screen
/// hands one over and forgets it. The one secret here is `recoveryKey`.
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

    /// The recovery key while the app shows it: until the user saved it or put
    /// it off, or the vault locks.
    private(set) var recoveryKey: String?
    /// Whether the open vault's recovery key was made here and isn't saved.
    private(set) var isKeyUnsaved = false
    /// Whether no master password opens the locked vault, only its recovery
    /// key.
    private(set) var recoveryOnly = false

    /// What automatic syncs and iOS's list of logins go by.
    enum Event {
        case opened, locked
        /// The user changed something in the vault.
        case changed
        /// What the open vault holds was read anew: it opened, or something
        /// changed in it, here or by a sync.
        case read
        /// There is no vault to open.
        case missing
    }
    @ObservationIgnored var tell: (Event) -> Void = { _ in }

    let device: DeviceUnlock
    private let vault: any VaultBridge
    /// Has the recovery key that a sync brought, if one waits for the master
    /// password.
    private let sync: (any SyncBridge)?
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
        vault: any VaultBridge, device: DeviceUnlock, sync: (any SyncBridge)? = nil,
        now: @escaping () -> Moment = Moment.now, lockAfter: @escaping () -> LockAfter = { .chosen }
    ) {
        self.vault = vault
        self.sync = sync
        self.device = device
        self.now = now
        self.lockAfter = lockAfter
        lastUse = now().uptime
    }

    private var isOpen: Bool { if case .unlocked = state { true } else { false } }

    func refresh() async {
        await settle()
    }

    /// Sets this iPhone's master password for the vault that came, and opens
    /// it. `false` if it didn't.
    func setMasterPassword(_ master: String, again: String) async -> Bool {
        guard accepts(master, again: again) else { return false }
        return await run(typed: true) { try await $0.setMasterPassword(master) }
    }

    /// The vault that came isn't the user's.
    func discardReceived() async {
        await vault.discardReceived()
        await settle()
    }

    /// Makes a vault with this master password, open, and shows its recovery
    /// key. `false` if it didn't.
    func create(_ master: String, again: String) async -> Bool {
        guard accepts(master, again: again) else { return false }
        return await run(typed: true) { recoveryKey = try await $0.create(master) }
    }

    /// Opens the vault with its recovery key and sets a new master password.
    /// `false` if it didn't.
    func recover(_ key: String, _ master: String, again: String) async -> Bool {
        if key.allSatisfy(\.isWhitespace) {
            problem = .emptyRecoveryKey
            return false
        }
        guard accepts(master, again: again) else { return false }
        let opened = await run(typed: true) {
            try await $0.recover(key, master)
            try? await sync?.takeRecoveryKey(master)
        }
        if problem == .wrongMaster {
            problem = await sync?.hasNewerRecoveryKey() == true ? .newerRecoveryKey : .wrongRecoveryKey
        }
        return opened
    }

    /// Whether a new master password will do; `problem` says why not.
    private func accepts(_ master: String, again: String) -> Bool {
        problem = master.isEmpty ? .emptyMaster : master != again ? .mismatch : nil
        return problem == nil
    }

    /// Shows the recovery key that isn't saved yet again, and says what went
    /// wrong, if anything did.
    func showRecoveryKey() async -> Problem? {
        let before = locks
        do {
            let key = try await vault.unsavedRecoveryKey()
            if locks == before {
                recoveryKey = key
                isKeyUnsaved = key != nil
            }
            return nil
        } catch {
            return .telling(error)
        }
    }

    /// The user is done with the recovery key on the screen. Until they saved
    /// it, the app reminds them.
    func hideRecoveryKey(saved: Bool) async {
        if saved {
            // Where this fails, the app only reminds them once more.
            try? await vault.recoveryKeySaved()
            isKeyUnsaved = false
        }
        recoveryKey = nil
    }

    /// Opens the vault. `false` if it didn't.
    func unlock(_ master: String) async -> Bool {
        if master.isEmpty {
            problem = .emptyMaster
            return false
        }
        return await run(typed: true) {
            try await $0.unlock(master)
            // One that fails leaves the vault open as it is, and is tried
            // again the next time.
            try? await sync?.takeRecoveryKey(master)
        }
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

    /// Makes sure it is the user, before `work` that can't be undone, which
    /// gets their yes for the core. Throws if it isn't.
    func confirm<T>(_ master: String, _ work: (Authorization) async -> T) async throws -> T {
        try await vault.verifyMasterPassword(master)
        return await work(.masterPassword(password: master))
    }

    /// The same with Face ID or Touch ID, whose question says `reason`.
    func confirmWithDevice<T>(_ reason: String, _ work: (Authorization) async -> T) async throws -> T {
        try await device.confirm(reason, vault, work)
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
        recoveryKey = nil
        if isOpen { state = .locked }
        tell(.locked)
        return Task {
            await vault.lock()
            await settle()
        }
    }

    /// The user did something in the app.
    func used() {
        lastUse = now().uptime
    }

    /// Locks if nobody has used the app for `lockAfter`, and says when to look
    /// again.
    func lockIfIdle() async -> TimeInterval {
        // The recovery key takes a while to write down.
        let after = TimeInterval(max(lockAfter().rawValue, recoveryKey == nil ? 0 : LockAfter.minutes5.rawValue))
        let left = lastUse + after - now().uptime
        if left > 0 { return left }
        used()
        idles += 1
        if isOpen { await lock() }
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
        tell(.changed)
        return result
    }

    /// A sync ended: what it brought is in the vault. One the user started, here
    /// or on the other device, counts as use.
    func synced(byUser: Bool = true) async {
        if byUser { used() }
        await settle()
        changes += 1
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
        if locks != before {
            recoveryKey = nil
            await vault.lock()
        }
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
            case .missing:
                state = .missing
                tell(.missing)
            case .received:
                // `nil`: it was thrown away meanwhile.
                state = try await vault.received().map(VaultState.received) ?? .missing
            case .locked:
                recoveryOnly = !info.hasMasterPassword
                state = .locked
            case .unlocked:
                let contents = VaultContents(logins: try await vault.logins(), projects: try await vault.projects())
                let unsaved = try await vault.isRecoveryKeyUnsaved()
                if locks == before {
                    let opens = !isOpen
                    isKeyUnsaved = unsaved
                    state = .unlocked(contents)
                    if opens { tell(.opened) }
                    tell(.read)
                }
            }
        } catch {
            if locks == before { state = .failed(Problem(error)) }
        }
    }
}
