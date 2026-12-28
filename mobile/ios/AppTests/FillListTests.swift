import Foundation
import SshkmCore
import Synchronization
import Testing

@testable import SSHKeyManager

/// iOS's list of logins without iOS.
final class FakeFillStore: FillStore {
    struct State {
        var isOn = true
        var list: [FillIdentity] = []
        /// The user names of each list it had.
        var lists: [Set<String>] = []
        var replaced = 0
        var broken = false
    }
    let state = Mutex(State())

    var titles: [String] { state.withLock { $0.list.map(\.id) } }
    var replaced: Int { state.withLock { $0.replaced } }

    func isOn() async -> Bool { state.withLock { $0.isOn } }
    func replace(with logins: [FillIdentity]) async throws {
        try state.withLock {
            if !$0.isOn || $0.broken { throw CocoaError(.fileWriteUnknown) }
            $0.list = logins
            $0.replaced += 1
            $0.lists.append(Set(logins.map(\.username)))
        }
    }
}

extension UserDefaults {
    /// Settings of the test's own.
    static func made() -> UserDefaults { UserDefaults(suiteName: "test-\(UUID().uuidString)")! }
}

/// What iOS may offer follows the vault.
@MainActor
struct FillListTests {
    private let store = FakeFillStore()
    private let vault = FakeVault(.unlocked)
    private let fill: FillList
    private let session: VaultSession
    private let settings = UserDefaults.made()

    init() {
        fill = FillList(store: store, settings: settings)
        session = .made(vault)
        // As in the app.
        _ = VaultHome(session: session, device: NoDevice(), isAuto: false, fill: fill)
    }

    /// All that was asked of the list is done.
    private func settled() async { await fill.settled() }

    @Test func iOSHasTheListAfterTheVaultOpenedAndAfterEachChange() async throws {
        await vault.has([.made("Forge"), .made("Old", inTrash: true)])
        await session.refresh()
        await settled()
        #expect(store.titles == ["Forge"])

        let mail = try await session.change { try await $0.addLogin(LoginInput(title: "Mail")) }
        await settled()
        #expect(store.titles == ["Forge", "Mail"])
        try await session.change { try await $0.trashLogin(mail) }
        await settled()
        #expect(store.titles == ["Forge"])
        try await session.change { try await $0.restoreLogin(mail) }
        await settled()
        #expect(store.titles == ["Forge", "Mail"])

        // What another device changed.
        await vault.syncs(.made(.made("From the laptop")))
        await session.synced(byUser: false)
        await settled()
        #expect(store.titles == ["Forge", "Mail", "From the laptop"])

        // iOS offers them while the vault is locked, too.
        await session.lock()
        await settled()
        #expect(store.titles.count == 3)
    }

    @Test func whatIsTheSameIsntGivenAgain() async {
        await vault.has([.made("Forge")])
        await session.refresh()
        await session.synced()
        await settled()
        #expect(store.replaced == 1)
        // The user may have turned AutoFill off and on: iOS's list is empty.
        store.state.withLock { $0.list = [] }
        await session.lock()
        _ = await session.unlock("made up")
        await settled()
        #expect(store.titles == ["Forge"])
    }

    @Test func whereAutoFillIsOffIOSGetsNothing() async {
        store.state.withLock { $0.isOn = false }
        await vault.has([.made("Forge")])
        await session.refresh()
        await settled()
        #expect(store.titles.isEmpty && store.replaced == 0)
        // Turned on meanwhile, and off and on again.
        store.state.withLock { $0.isOn = true }
        await session.synced()
        await settled()
        #expect(store.titles == ["Forge"])
        store.state.withLock {
            $0.isOn = false
            $0.list = []
        }
        await session.synced()
        await settled()
        store.state.withLock { $0.isOn = true }
        await session.synced()
        await settled()
        #expect(store.titles == ["Forge"])
    }

    @Test func aListIOSDidntTakeIsGivenAgain() async {
        store.state.withLock { $0.broken = true }
        await vault.has([.made("Forge")])
        await session.refresh()
        await settled()
        #expect(store.titles.isEmpty)
        store.state.withLock { $0.broken = false }
        await session.synced()
        await settled()
        #expect(store.titles == ["Forge"])
    }

    @Test func withoutAVaultTheListIsEmpty() async {
        store.state.withLock { $0.list = [FillIdentity(id: "Forge", address: "", username: "")] }
        let session = VaultSession.made(FakeVault(.missing))
        _ = VaultHome(session: session, device: NoDevice(), isAuto: false, fill: fill)
        await session.refresh()
        await settled()
        #expect(store.titles.isEmpty)
    }

    /// The vault went while AutoFill was off: iOS keeps the old list and takes
    /// no empty one. Once AutoFill is on again, the list goes before the new
    /// vault opens, also in an app started anew.
    @Test func anOldListGoesAsSoonAsIOSLetsIt() async {
        await vault.has([.made("Forge")])
        await session.refresh()
        await settled()
        store.state.withLock { $0.isOn = false }
        await fill.clear().value
        fill.cameBack()
        await settled()
        #expect(store.titles == ["Forge"])

        store.state.withLock { $0.isOn = true }
        let again = FillList(store: store, settings: settings)
        again.cameBack()
        await again.settled()
        #expect(store.titles.isEmpty)
        let replaced = store.replaced
        again.cameBack()
        await again.settled()
        #expect(store.replaced == replaced)
    }

    /// The list of the vault here stays when the user comes back.
    @Test func comingBackLeavesTheListOfThisVault() async {
        await vault.has([.made("Forge")])
        await session.refresh()
        fill.cameBack()
        await settled()
        #expect(store.titles == ["Forge"])
        // Also after one that was emptied for it.
        await fill.clear().value
        await session.synced()
        fill.cameBack()
        await settled()
        #expect(store.titles == ["Forge"])
    }

    /// The vault locks while the list is read from it: iOS keeps what it has.
    @Test func aVaultThatLocksMeanwhileChangesNothing() async throws {
        await vault.has([.made("Forge")])
        await session.refresh()
        await settled()
        await vault.hold()
        let change = fill.update { [vault] in try await vault.fillIdentities() }
        while await !vault.waiting { await Task.yield() }
        await vault.lock()
        await vault.go()
        await change.value
        #expect(store.titles == ["Forge"] && store.replaced == 1)
    }

    /// The vault goes while an update is under way: the list ends empty.
    @Test func theLastWordIsTheLastOneAskedFor() async {
        await vault.has([.made("Forge")])
        await session.refresh()
        await settled()
        await vault.has([.made("Forge"), .made("Mail")])
        await vault.hold()
        fill.update { [vault] in try await vault.fillIdentities() }
        while await !vault.waiting { await Task.yield() }
        let cleared = fill.clear()
        await vault.go()
        await cleared.value
        #expect(store.titles.isEmpty && store.replaced == 3)
    }
}
