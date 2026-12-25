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

    private let vault: any VaultBridge
    /// Counts the locks. What opens the vault takes a while, and the app may
    /// leave the screen meanwhile: the vault then stays locked.
    private var locks = 0

    init(vault: any VaultBridge) {
        self.vault = vault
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
        return await run { try await $0.setMasterPassword(master) }
    }

    /// Opens the vault. `false` if it didn't.
    func unlock(_ master: String) async -> Bool {
        if master.isEmpty {
            problem = .emptyMaster
            return false
        }
        return await run { try await $0.unlock(master) }
    }

    func lock() async {
        locks += 1
        problem = nil
        await vault.lock()
        await settle()
    }

    /// Locks as the app leaves the screen. What it showed goes at once.
    func lockInBackground() {
        if case .unlocked = state { state = .locked }
        Task { await lock() }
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

    private func run(_ work: (any VaultBridge) async throws -> Void) async -> Bool {
        guard !busy else { return false }
        busy = true
        problem = nil
        defer { busy = false }
        let before = locks
        do {
            try await work(vault)
        } catch {
            problem = Problem(error)
            return false
        }
        if locks != before { await vault.lock() }
        await settle()
        return true
    }

    /// Reads where the vault stands. If a lock comes meanwhile, what was read
    /// is of the vault before it, and so is a failure: `lock()` reads again.
    private func settle() async {
        let before = locks
        do {
            switch try await vault.info().status {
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
