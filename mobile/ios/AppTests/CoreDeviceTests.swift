import Foundation
import SshkmCore
import Synchronization
import Testing

@testable import SSHKeyManager

/// This iPhone's device key, with the real core.
struct CoreDeviceTests {
    private let folder = FileManager.default.temporaryDirectory.appending(path: "device-\(UUID().uuidString)")
    private let keys = FakeDeviceKeys()

    /// The app as it starts.
    private func started() -> CoreDevice {
        let vault = PhoneVault(folder: folder.appending(path: "vault").path)
        return CoreDevice(folder: folder, name: "iPhone", keys: keys, vault: vault)
    }

    @Test func theKeyIsMadeOnceAndStays() async throws {
        defer { try? FileManager.default.removeItem(at: folder) }
        let first = started()
        #expect(keys.kept.withLock { $0.isEmpty }, "nothing needs it yet")
        let key = try await first.key()
        #expect(try await first.key() == key)
        #expect(keys.kept.withLock { $0.mapValues(\.count) } == [key: 64])
        #expect(try await started().key() == key)
    }

    @Test func aKeyThatCantBeReadNowIsNotReplaced() async throws {
        defer { try? FileManager.default.removeItem(at: folder) }
        let key = try await started().key()
        keys.broken.withLock { $0 = true }
        await #expect(throws: DeviceKeychain.Failure.self) { try await started().key() }
        keys.broken.withLock { $0 = false }
        #expect(try await started().key() == key)
    }

    @Test func aKeyOfAnotherInstallIsNotTaken() async throws {
        defer { try? FileManager.default.removeItem(at: folder) }
        let old = try await started().key()
        // Deleted and installed again: the Keychain may still have it.
        try FileManager.default.removeItem(at: folder)
        let new = try await started().key()
        #expect(new != old)
    }

    @Test func aKeyGoesWithItsFolder() async throws {
        defer { try? FileManager.default.removeItem(at: folder) }
        keys.keep(Data([1]), named: "another folder's")
        _ = try await started().key()
        #expect(keys.names.count == 2)
        CoreDevice.forgetKey(in: folder, keys: keys)
        #expect(keys.names == ["another folder's"])
        // One that never needed a key has none to forget.
        CoreDevice.forgetKey(in: folder.appending(path: "none"), keys: keys)
        #expect(keys.names == ["another folder's"])
    }

    /// A vault made here is no other device's: nobody is looked for, nor told
    /// of this iPhone.
    @Test func aVaultMadeHereHasNobodyToSyncWith() async throws {
        defer { try? FileManager.default.removeItem(at: folder) }
        let vault = PhoneVault(folder: folder.appending(path: "vault").path)
        let device = CoreDevice(folder: folder, name: "iPhone", keys: keys, vault: vault)
        _ = try await CoreVault(vault).create("a made-up master password")
        #expect(try await device.myDevices(here: []).allSatisfy(\.this))
        #expect(try await device.presenceNames().isEmpty)
        #expect(try await device.recognize([.made("a neighbour's")]).isEmpty)
        let stranger = await #expect(throws: CoreError.self) { try await device.remove("a stranger's") }
        #expect(stranger.map(Problem.init) == .gone)
        await CoreVault(vault).lock()
        await #expect(throws: CoreError.self) { try await device.myDevices(here: []) }
    }

    @Test func aNameWithNothingToReadKeepsTheOldOne() async throws {
        defer { try? FileManager.default.removeItem(at: folder) }
        let device = started()
        #expect(try await device.rename(" Work iPhone ") == "Work iPhone")
        #expect(try await device.rename(" \u{7} ") == "Work iPhone")
    }

    @Test func aCodeIsReadForTheNetworksOfThisIPhone() throws {
        let invalid = #expect(throws: CoreError.self) { try started().read("https://example.com") }
        guard case .Failed(.invalidInput, _)? = invalid else {
            Issue.record("\(String(describing: invalid))")
            return
        }
    }

    @Test func theKeychainKeepsAKeyForEachName() throws {
        let keychain = DeviceKeychain(service: "test-\(UUID().uuidString)")
        defer { keychain.forgetAll() }
        #expect(try keychain.key(named: "a") == nil)
        try keychain.keep(Data([1]), named: "a")
        #expect(try keychain.key(named: "a") == Data([1]))
        try keychain.keep(Data([2]), named: "b")
        try keychain.keep(Data([3]), named: "b")
        #expect(try keychain.key(named: "a") == Data([1]))
        #expect(try keychain.key(named: "b") == Data([3]))
        keychain.forget("a")
        #expect(try keychain.key(named: "a") == nil)
        #expect(try keychain.key(named: "b") == Data([3]))
        keychain.forgetAll()
        #expect(try keychain.key(named: "b") == nil)
    }

    /// The AutoFill extension reads the shared part of the Keychain, and needs
    /// this key for nothing. What is saved without naming a part must not land
    /// there.
    @Test func theAutoFillExtensionCantReachTheDeviceKey() throws {
        let service = "test-\(UUID().uuidString)"
        let keychain = DeviceKeychain(service: service)
        defer { keychain.forgetAll() }
        try keychain.keep(Data([1]), named: "a")

        let item: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword, kSecAttrService: service, kSecReturnAttributes: true,
        ]
        var found: CFTypeRef?
        #expect(SecItemCopyMatching(item as CFDictionary, &found) == errSecSuccess)
        let group = (found as? [CFString: Any])?[kSecAttrAccessGroup] as? String
        let app = try #require(Bundle.main.bundleIdentifier)
        #expect(group?.hasSuffix(".\(app)") == true, "the app's own part, not \(group ?? "any")")

        #expect(!AppGroup.name.isEmpty)
        let shared = item.merging([kSecAttrAccessGroup: AppGroup.name]) { $1 }
        #expect(SecItemCopyMatching(shared as CFDictionary, nil) == errSecItemNotFound)
    }

    @Test func onlyNetworksWithNeighboursCount() {
        let up = UInt32(IFF_UP | IFF_RUNNING)
        #expect(LocalNetworks.isShared(up | UInt32(IFF_BROADCAST)))
        #expect(!LocalNetworks.isShared(UInt32(IFF_BROADCAST)), "off")
        #expect(!LocalNetworks.isShared(up | UInt32(IFF_POINTOPOINT)), "the mobile network, a VPN")
        #expect(!LocalNetworks.isShared(up | UInt32(IFF_LOOPBACK)))
        #expect(LocalNetworks.current().allSatisfy { $0.address != "127.0.0.1" && $0.prefix <= 128 })
    }
}
