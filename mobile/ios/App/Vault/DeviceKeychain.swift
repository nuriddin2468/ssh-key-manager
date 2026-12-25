import Foundation
import Security

/// Where this iPhone's device key is kept; the tests have a place of their
/// own.
protocol DeviceKeyStore: Sendable {
    /// `nil` when it isn't there. Throws when it can't be read now, so that
    /// nobody takes that for none and makes another.
    func key(named name: String) throws -> Data?
    /// Keeps the key, in place of any other of this name.
    func keep(_ key: Data, named name: String) throws
    func forget(_ name: String)
    /// Also what a deleted app left behind.
    func forgetAll()
}

/// The Keychain: the key is there while the iPhone is unlocked, and never
/// leaves it, not in a backup either.
struct DeviceKeychain: DeviceKeyStore {
    struct Failure: Error { let status: OSStatus }

    var service = "device-key"

    func key(named name: String) throws -> Data? {
        var item = query(name)
        item[kSecReturnData] = true
        var found: CFTypeRef?
        let status = SecItemCopyMatching(item as CFDictionary, &found)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let key = found as? Data else { throw Failure(status: status) }
        return key
    }

    func keep(_ key: Data, named name: String) throws {
        forget(name)
        var item = query(name)
        item[kSecAttrAccessible] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        item[kSecValueData] = key
        let status = SecItemAdd(item as CFDictionary, nil)
        guard status == errSecSuccess else { throw Failure(status: status) }
    }

    func forget(_ name: String) {
        SecItemDelete(query(name) as CFDictionary)
    }

    func forgetAll() {
        SecItemDelete([kSecClass: kSecClassGenericPassword, kSecAttrService: service] as CFDictionary)
    }

    private func query(_ name: String) -> [CFString: Any] {
        [kSecClass: kSecClassGenericPassword, kSecAttrService: service, kSecAttrAccount: name]
    }
}
