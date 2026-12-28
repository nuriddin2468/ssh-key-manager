import Foundation
import SshkmCore

/// What filling a login asks of the vault: it opens it and reads.
protocol FillVault: Sendable {
    func info() async throws -> VaultInfo
    /// How much memory opening it takes at least, in bytes.
    func openingMemory() async throws -> UInt64
    func unlockWithDevice(_ slot: String, _ key: Data) async throws
    func logins() async throws -> [Login]
    func matches(_ services: [FillService]) async throws -> ServiceMatches
    /// What filling this login there takes.
    func check(_ id: String, _ services: [FillService]) async throws -> FillCheck
    /// `confirmed`: the user said yes to `FillCheck.askSite`.
    func fill(_ id: String, _ services: [FillService], confirmed: Bool) async throws -> FillValues
    func lock() async
}

/// The core's vault, for the AutoFill extension. It has none of the calls that
/// write: the app may be writing to the same files, and it alone does. On a
/// queue of its own, as in the app (`CoreVault`).
actor CoreFillVault: FillVault {
    private let queue = DispatchSerialQueue(label: "dev.sshkeymanager.fill", qos: .userInitiated)
    private let vault: PhoneVault

    nonisolated var unownedExecutor: UnownedSerialExecutor { queue.asUnownedSerialExecutor() }

    init(_ vault: PhoneVault) {
        self.vault = vault
    }

    func info() throws -> VaultInfo { try vault.info() }
    func openingMemory() throws -> UInt64 { try vault.openingMemory() }
    func unlockWithDevice(_ slot: String, _ key: Data) throws { try vault.unlockWithDevice(slotId: slot, key: key) }
    func logins() throws -> [Login] { try vault.logins() }
    func matches(_ services: [FillService]) throws -> ServiceMatches {
        try vault.autofillServiceMatches(services: services)
    }
    func check(_ id: String, _ services: [FillService]) throws -> FillCheck {
        try vault.autofillServiceCheck(services: services, id: id)
    }
    func fill(_ id: String, _ services: [FillService], confirmed: Bool) throws -> FillValues {
        try vault.autofillServiceFill(services: services, id: id, confirmed: confirmed)
    }
    func lock() { vault.lock() }
}
