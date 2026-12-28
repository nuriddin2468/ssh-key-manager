import Combine
import UIKit
import UIKit.UIGestureRecognizerSubclass

/// What counts as the user using the app: a touch, typing, as the keyboard is
/// no window of the app's, and VoiceOver's way through a screen.
enum Use {
    static var all: some Publisher<Notification, Never> {
        Publishers.MergeMany(
            [
                TouchWatch.touched, UITextField.textDidChangeNotification, UITextView.textDidChangeNotification,
                UIAccessibility.elementFocusedNotification,
            ]
            .map { NotificationCenter.default.publisher(for: $0) }
        )
    }
}

/// Tells of every touch in a window and takes none from it.
final class TouchWatch: UIGestureRecognizer {
    nonisolated static let touched = Notification.Name("dev.sshkeymanager.touched")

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
