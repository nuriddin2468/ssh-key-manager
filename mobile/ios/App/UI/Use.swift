import Combine
import SwiftUI
import UIKit
import UIKit.UIGestureRecognizerSubclass

/// Tells of every touch in a window and takes none from it.
final class TouchWatch: UIGestureRecognizer {
    static let touched = Notification.Name("dev.sshkeymanager.touched")

    init() {
        super.init(target: nil, action: nil)
        cancelsTouchesInView = false
        delaysTouchesEnded = false
    }

    override func touchesBegan(_: Set<UITouch>, with _: UIEvent) {
        NotificationCenter.default.post(name: Self.touched, object: nil)
        state = .failed
    }
}

/// Locks the vault as the app leaves the screen, and on it once nobody has
/// used the app for a while. Typing counts as use, the keyboard being no window
/// of the app's, and so does VoiceOver's way through a screen.
struct LocksItself: ViewModifier {
    let session: VaultSession
    @Environment(\.scenePhase) private var phase

    private static let uses = [
        TouchWatch.touched, UITextField.textDidChangeNotification, UITextView.textDidChangeNotification,
        UIAccessibility.elementFocusedNotification,
    ]

    func body(content: Content) -> some View {
        content
            .onReceive(Publishers.MergeMany(Self.uses.map { NotificationCenter.default.publisher(for: $0) })) { _ in
                session.used()
            }
            .onChange(of: phase) { _, phase in
                // iOS stops the app a few seconds after it leaves the screen,
                // so no timer could lock the vault later.
                if phase == .background { session.lockInBackground() }
            }
            .task(id: phase == .background) {
                if phase != .background { await session.lockWhenIdle() }
            }
    }
}
