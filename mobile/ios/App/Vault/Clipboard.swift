import UIKit
import UniformTypeIdentifiers

/// The system clipboard. What is copied here stays on this iPhone (no
/// Universal Clipboard), and iOS itself removes a secret after a while, also
/// when the app is locked or gone by then. A later copy, of any app, isn't
/// touched.
enum Clipboard {
    /// As on computers and on Android. `Notice` says it too.
    static let seconds = 30

    @MainActor
    static func copy(_ text: String, secret: Bool, to pasteboard: UIPasteboard = .general) {
        pasteboard.setItems([[UTType.utf8PlainText.identifier: text]], options: options(secret: secret))
    }

    static func options(secret: Bool, now: Date = .now) -> [UIPasteboard.OptionsKey: Any] {
        var options: [UIPasteboard.OptionsKey: Any] = [.localOnly: true]
        if secret { options[.expirationDate] = now.addingTimeInterval(TimeInterval(seconds)) }
        return options
    }
}
