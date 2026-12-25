import Foundation

/// Where the app keeps what is private to it: the vault, and later the
/// device key, the sync state and the carried hosts, each in a folder of its
/// own. None of it goes to a backup, in iCloud or on a computer, and none
/// can be read while the iPhone is locked.
struct AppFolder {
    let url: URL

    /// Makes the folder if it isn't there, and sets both rules on it each
    /// time: what the core makes inside takes the folder's protection, and
    /// what is inside an excluded folder is excluded with it.
    init(in parent: URL) throws {
        var folder = parent.appending(path: "private", directoryHint: .isDirectory)
        let protection: [FileAttributeKey: Any] = [.protectionKey: FileProtectionType.complete]
        let files = FileManager.default
        try files.createDirectory(at: folder, withIntermediateDirectories: true, attributes: protection)
        try files.setAttributes(protection, ofItemAtPath: folder.path)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try folder.setResourceValues(values)
        url = folder
    }

    /// The app's own vault; one that fails every call, with the reason the
    /// app words for the user, if its folder can't be made.
    @MainActor
    static func session() -> VaultSession {
        do {
            let folder = try AppFolder(in: parent).url
            return VaultSession(
                vault: CoreVault(folder: folder.appending(path: "vault", directoryHint: .isDirectory)),
                device: DeviceUnlock(keys: Keychain(), file: UnlockFile(url: folder.appending(path: "unlock.json")))
            )
        } catch {
            return VaultSession(vault: NoStorage(), device: DeviceUnlock(keys: Keychain(), file: nil))
        }
    }

    private static var parent: URL {
        #if DEBUG
            // The UI test names a folder of its own, so that it never meets
            // the vault this app has.
            if let test = UserDefaults.standard.string(forKey: "test-folder") {
                return .temporaryDirectory.appending(path: test, directoryHint: .isDirectory)
            }
        #endif
        return .applicationSupportDirectory
    }
}
