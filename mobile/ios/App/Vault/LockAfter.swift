import Foundation

/// How long the open vault stays open on the screen without a touch, in
/// seconds: the choices and the default of the Android app. Leaving the app
/// locks it at once, whatever is chosen.
enum LockAfter: Int, CaseIterable {
    case seconds30 = 30
    case minute1 = 60
    case minutes5 = 300
    case minutes15 = 900

    static let standard = LockAfter.minute1
    /// In the app's settings (`UserDefaults`).
    static let key = "lock-after"

    static var chosen: LockAfter {
        LockAfter(rawValue: UserDefaults.standard.integer(forKey: key)) ?? standard
    }

    var label: LocalizedStringResource {
        switch self {
        case .seconds30: "30 seconds"
        case .minute1: "1 minute"
        case .minutes5: "5 minutes"
        case .minutes15: "15 minutes"
        }
    }
}
