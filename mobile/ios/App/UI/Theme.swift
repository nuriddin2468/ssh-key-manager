import SshkmCore
import SwiftUI

// The desktop app's tokens (src/styles/app.css), as the Android theme has
// them (ui/theme/Color.kt): the same names mean the same colour everywhere.
// Text and lines are the system's own, so that Increase Contrast works.

extension ShapeStyle where Self == Color {
    /// The app's accent, `--accent-1`: buttons, icons, the text of links.
    static var accent1: Color { .init(light: 0x0F766E, dark: 0x5EEAD4) }
    /// The accent on what has the colour of text (`fg`), as a notice has:
    /// Android's `inversePrimary`.
    static var accentInverse: Color { .init(light: 0x5EEAD4, dark: 0x0F766E) }
    /// A switch that is on: iOS gives it a white knob, and `accent1` is too
    /// light for that in the dark.
    static var switchOn: Color { .init(light: 0x0F766E, dark: 0x0D9488) }
    /// Text on the accent, `--accent-ink`.
    static var accentInk: Color { .init(light: 0xFFFFFF, dark: 0x06201E) }
    /// The page, `--color-canvas`.
    static var canvas: Color { .init(light: 0xECEEF2, dark: 0x0A0D14) }
    /// Cards and fields on it, `--color-card` and `--color-popover`.
    static var card: Color { .init(light: 0xFFFFFF, dark: 0x161B27) }
    /// Text, `--color-fg`.
    static var fg: Color { .init(light: 0x0F1420, dark: 0xF2F4F8) }
    /// Text beside it, `--color-muted`.
    static var muted: Color { .init(light: 0x4B5567, dark: 0xA7B0C0) }
    /// The edges of fields and empty bars, `--color-faint`.
    static var faint: Color { .init(light: 0x6B7484, dark: 0x5C667A) }
    /// A small label and its text, in the second accent: Android's
    /// `secondaryContainer`.
    static var badge: Color { .init(light: 0xEDE9FE, dark: 0x2E1F5E) }
    static var badgeInk: Color { .init(light: 0x4C1D95, dark: 0xDDD6FE) }
    /// What to be careful about, `--color-warning`.
    static var warning: Color { .init(light: 0x93500A, dark: 0xFFC266) }
    /// What went wrong, `--color-critical`.
    static var critical: Color { .init(light: 0xB42318, dark: 0xFF9B9B) }
}

/// The colours of a password's strength, `--color-strength-*`.
enum StrengthColor {
    /// For zxcvbn's score, 0 to 4: 0 and 1 are both weak.
    static func of(_ score: Int) -> Color {
        switch score {
        case ...1: .init(light: 0xB42318, dark: 0xFF6B6B)
        case 2: .init(light: 0x93500A, dark: 0xFFB547)
        case 3: .init(light: 0x0F766E, dark: 0x5EEAD4)
        default: .init(light: 0x115E59, dark: 0x14B8A6)
        }
    }
}

extension ProjectColor {
    /// The desktop app's palette, as Android has it.
    var tone: Color {
        switch self {
        case .teal: .init(light: 0x0D9488, dark: 0x5EEAD4)
        case .blue: .init(light: 0x2563EB, dark: 0x7DD3FC)
        case .indigo: .init(light: 0x4F46E5, dark: 0xA5B4FC)
        case .violet: .init(light: 0x7C3AED, dark: 0xC4B5FD)
        case .pink: .init(light: 0xDB2777, dark: 0xF9A8D4)
        case .red: .init(light: 0xE11D48, dark: 0xFDA4AF)
        case .orange: .init(light: 0xEA580C, dark: 0xFDBA74)
        case .amber: .init(light: 0xD97706, dark: 0xFCD34D)
        case .green: .init(light: 0x16A34A, dark: 0x86EFAC)
        case .slate: .init(light: 0x475569, dark: 0xCBD5E1)
        }
    }
}

enum Metric {
    /// Corners of fields, buttons and cards.
    static let corner: CGFloat = 12
    /// The least a finger needs.
    static let touch: CGFloat = 44
    /// Text and forms get no wider than this.
    static let content: CGFloat = 480
}

/// The app's switches, all of them: set once, where the app starts.
struct AppSwitch: ToggleStyle {
    func makeBody(configuration: Configuration) -> some View {
        Toggle(configuration).toggleStyle(.switch).tint(.switchOn)
    }
}

extension Color {
    init(light: UInt32, dark: UInt32) {
        self.init(uiColor: UIColor { $0.userInterfaceStyle == .dark ? UIColor(rgb: dark) : UIColor(rgb: light) })
    }
}

extension UIColor {
    fileprivate convenience init(rgb: UInt32) {
        self.init(
            red: CGFloat(rgb >> 16 & 0xFF) / 255,
            green: CGFloat(rgb >> 8 & 0xFF) / 255,
            blue: CGFloat(rgb & 0xFF) / 255,
            alpha: 1
        )
    }
}
