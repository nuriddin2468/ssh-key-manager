import SwiftUI

extension Text {
    /// A text of the app, shown as it is. `Text(_:)` reads Markdown, also in
    /// what the text quotes, and a computer that isn't trusted yet could put
    /// a link in its name. For every text with a name or a title in it.
    init(plain text: LocalizedStringResource) {
        self.init(verbatim: String(localized: text))
    }
}
