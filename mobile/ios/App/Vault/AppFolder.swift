import Foundation
import SshkmCore
import UIKit

/// Where the app keeps what is private to it: the vault, what goes with this
/// iPhone's device key, and the hosts it carries, each in a folder of its own.
/// None of it goes to a backup, in iCloud or on a computer, and none can be
/// read while the iPhone is locked.
struct AppFolder {
    let url: URL
    /// It wasn't there: the app starts for the first time, or again after it
    /// was deleted.
    let isNew: Bool

    /// Makes the folder if it isn't there, and sets both rules on it each
    /// time: what the core makes inside takes the folder's protection, and
    /// what is inside an excluded folder is excluded with it.
    init(in parent: URL) throws {
        var folder = parent.appending(path: "private", directoryHint: .isDirectory)
        let protection: [FileAttributeKey: Any] = [.protectionKey: FileProtectionType.complete]
        let files = FileManager.default
        isNew = !files.fileExists(atPath: folder.path)
        try files.createDirectory(at: folder, withIntermediateDirectories: true, attributes: protection)
        try files.setAttributes(protection, ofItemAtPath: folder.path)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try folder.setResourceValues(values)
        url = folder
    }

    /// The app's own vault, and this iPhone's way to the user's computers; both
    /// fail every call, with the reason the app words for the user, if their
    /// folder can't be made.
    @MainActor
    static func open() -> (session: VaultSession, pairing: PairingModel) {
        let session: VaultSession
        let device: any PairingBridge
        do {
            let folder = try AppFolder(in: parent)
            let keys = DeviceKeychain(service: ["device-key", testFolder].compactMap(\.self).joined(separator: "."))
            // iOS keeps the keys of an app that was deleted.
            if folder.isNew { keys.forget() }
            let vault = PhoneVault(folder: folder.url.appending(path: "vault", directoryHint: .isDirectory).path)
            session = VaultSession(
                vault: CoreVault(vault),
                device: DeviceUnlock(keys: Keychain(), file: UnlockFile(url: folder.url.appending(path: "unlock.json")))
            )
            // "iPhone" on every iPhone: the name its user gave it needs an
            // entitlement from Apple.
            device = CoreDevice(folder: folder.url, name: UIDevice.current.name, keys: keys, vault: vault)
        } catch {
            session = VaultSession(vault: NoStorage(), device: DeviceUnlock(keys: Keychain(), file: nil))
            device = NoDevice()
        }
        return (session, PairingModel(bridge: device) { await session.refresh() })
    }

    private static var parent: URL {
        testFolder.map { .temporaryDirectory.appending(path: $0, directoryHint: .isDirectory) }
            ?? .applicationSupportDirectory
    }

    /// The UI test names a folder of its own, so that it never meets the vault
    /// this app has.
    private static var testFolder: String? {
        #if DEBUG
            UserDefaults.standard.string(forKey: "test-folder")
        #else
            nil
        #endif
    }
}
