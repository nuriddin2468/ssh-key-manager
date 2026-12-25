import Foundation
import SshkmCore
import Synchronization
import Testing

@testable import SSHKeyManager

/// This iPhone's device key, with the real core.
struct CoreDeviceTests {
    /// Keys kept in memory.
    private final class Keys: DeviceKeyStore {
        let kept = Mutex<[String: Data]>([:])
        let broken = Mutex(false)

        func key(named name: String) throws -> Data? {
            if broken.withLock({ $0 }) { throw DeviceKeychain.Failure(status: errSecInteractionNotAllowed) }
            return kept.withLock { $0[name] }
        }
        func keep(_ key: Data, named name: String) { kept.withLock { $0 = [name: key] } }
        func forget() { kept.withLock { $0 = [:] } }
    }

    private let folder = FileManager.default.temporaryDirectory.appending(path: "device-\(UUID().uuidString)")
    private let keys = Keys()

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
        #expect(keys.kept.withLock { Array($0.keys) } == [new])
    }

    @Test func aCodeIsReadForTheNetworksOfThisIPhone() throws {
        let invalid = #expect(throws: CoreError.self) { try started().read("https://example.com") }
        guard case .Failed(.invalidInput, _)? = invalid else {
            Issue.record("\(String(describing: invalid))")
            return
        }
    }

    @Test func theKeychainKeepsOneKey() throws {
        let keychain = DeviceKeychain(service: "test-\(UUID().uuidString)")
        defer { keychain.forget() }
        #expect(try keychain.key(named: "a") == nil)
        try keychain.keep(Data([1]), named: "a")
        #expect(try keychain.key(named: "a") == Data([1]))
        try keychain.keep(Data([2]), named: "b")
        #expect(try keychain.key(named: "a") == nil)
        #expect(try keychain.key(named: "b") == Data([2]))
        keychain.forget()
        #expect(try keychain.key(named: "b") == nil)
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
