import Foundation

/// What the app and its AutoFill extension have in common, by the name of
/// their app group (`SSHKM_APP_GROUP` in Config/App.xcconfig): the folder with
/// the vault, and the vault's key in the Keychain. The rest of the app's
/// Keychain, this iPhone's device key above all, stays its own.
enum AppGroup {
    /// The Keychain takes the name of an app group for one of its own.
    static let name = Bundle.main.object(forInfoDictionaryKey: "SSHKMAppGroup") as? String ?? ""

    /// iOS deletes it together with the app.
    static var folder: URL {
        guard let folder = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: name) else {
            fatalError("The app isn't signed with its app group: \(name)")
        }
        return folder
    }
}
