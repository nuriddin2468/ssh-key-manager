import Foundation
import UIKit

/// What the user's other devices call this iPhone: "iPhone", which is all that
/// iOS tells an app of its name without an entitlement from Apple, until the
/// user chooses another.
@MainActor
enum DeviceName {
    /// In the app's settings (`UserDefaults`): it stays when the vault is
    /// replaced.
    private static let key = "device-name"

    static var chosen: String {
        get { UserDefaults.standard.string(forKey: key) ?? UIDevice.current.name }
        set { UserDefaults.standard.set(newValue, forKey: key) }
    }
}
