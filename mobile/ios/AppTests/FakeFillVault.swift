import Foundation
import SshkmCore

@testable import SSHKeyManager

/// A vault to fill logins from, without the core.
actor FakeFillVault: FillVault {
    private(set) var isOpen = false
    /// What was asked of it, in order.
    private(set) var calls: [String] = []
    private var status = VaultStatus.locked
    private var slots: [String: Data] = ["slot": FakeFillVault.key]
    private var listed: [Login]
    private var checks: [String: FillCheck] = [:]
    private var empty: Set<String> = []
    private var memory: UInt64 = 0
    /// How many openings fail as they do while the app writes.
    private var misses = 0
    /// Runs once, before the next opening ends.
    private var meanwhile: (@Sendable () async -> Void)?

    static let id = "here"
    static let key = Data(repeating: 7, count: 32)

    init(_ logins: [Login] = [.made("Forge"), .made("Mail")]) { listed = logins }

    func isThere(as status: VaultStatus) { self.status = status }
    func has(slots: [String: Data]) { self.slots = slots }
    func says(_ check: FillCheck, to id: String) { checks[id] = check }
    func hasNothing(in id: String) { empty.insert(id) }
    func takes(_ memory: UInt64) { self.memory = memory }
    func misses(_ times: Int) { misses = times }
    func beforeOpening(_ work: @escaping @Sendable () async -> Void) { meanwhile = work }

    private func failure(_ code: ErrorCode) -> CoreError { .Failed(code: code, detail: "made up") }

    func info() -> VaultInfo {
        VaultInfo(status: status, vaultId: Self.id, hasMasterPassword: true, deviceSlots: slots.keys.sorted())
    }
    func openingMemory() -> UInt64 { memory }
    func unlockWithDevice(_ slot: String, _ key: Data) async throws {
        calls.append("open")
        if let work = meanwhile {
            meanwhile = nil
            await work()
        }
        if misses > 0 {
            misses -= 1
            throw failure(.notFound)
        }
        guard let opens = slots[slot] else { throw failure(.notFound) }
        guard opens == key else { throw failure(.wrongPassphrase) }
        isOpen = true
    }
    private func index(_ id: String) throws -> Int {
        guard isOpen else { throw failure(.vaultLocked) }
        guard let index = listed.firstIndex(where: { $0.id == id && !$0.inTrash }) else { throw failure(.notFound) }
        return index
    }
    func logins() throws -> [Login] {
        guard isOpen else { throw failure(.vaultLocked) }
        return listed
    }
    /// Those with the services' first address belong there.
    func matches(_ services: [FillService]) throws -> ServiceMatches {
        guard isOpen else { throw failure(.vaultLocked) }
        guard case .url(let address)? = services.first else { return ServiceMatches(host: nil, offers: []) }
        return ServiceMatches(
            host: URL(string: address)?.host(),
            offers: listed.filter { $0.url == address && !$0.inTrash }.map {
                FillOffer(id: $0.id, title: $0.title, username: $0.username, exact: true, allowed: true)
            }
        )
    }
    func check(_ id: String, _: [FillService]) throws -> FillCheck {
        _ = try index(id)
        return checks[id] ?? .allowed
    }
    func fill(_ id: String, _: [FillService], confirmed: Bool) throws -> FillValues {
        let login = listed[try index(id)]
        calls.append(confirmed ? "fill \(id), sure" : "fill \(id)")
        return empty.contains(id)
            ? FillValues(username: "", password: "")
            : FillValues(username: login.username, password: "password of \(login.title)")
    }
    func lock() {
        calls.append("lock")
        isOpen = false
    }
}
