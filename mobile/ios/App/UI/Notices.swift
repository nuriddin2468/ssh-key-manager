import Observation
import SwiftUI

/// What the app just did, said for a few seconds at the bottom of the
/// screen, and by VoiceOver.
enum Notice: Equatable {
    case copied(LocalizedStringResource)
    /// A secret: iOS removes it from the clipboard (`Clipboard.seconds`).
    case copiedSecret(LocalizedStringResource)
    case trashed(String)
    case restored(String)
    /// Face ID or Touch ID, by its name.
    case faceOn(String)
    /// One of the user's devices isn't any more.
    case removed(String)
    case lost(String)
    /// The question about a lost device needs no answer any more.
    case lossClosed

    var text: String {
        switch self {
        case .copied(let what): String(localized: "\(String(localized: what)) copied")
        case .copiedSecret(let what):
            String(localized: "\(String(localized: what)) copied. The clipboard clears in 30 seconds.")
        case .trashed(let title): String(localized: "“\(title)” moved to the recycle bin")
        case .restored(let title): String(localized: "“\(title)” restored")
        case .faceOn(let name): String(localized: "Unlocking with \(name) is on")
        case .removed(let name): String(localized: "Removed \(name) from your devices")
        case .lost(let name): String(localized: "\(name) is marked lost")
        case .lossClosed: String(localized: "This question is closed already")
        }
    }
}

@MainActor
@Observable
final class Notices {
    private(set) var current: Notice?
    private var ending: Task<Void, Never>?

    func show(_ notice: Notice) {
        ending?.cancel()
        current = notice
        AccessibilityNotification.Announcement(notice.text).post()
        ending = Task {
            try? await Task.sleep(for: .seconds(4))
            if !Task.isCancelled { current = nil }
        }
    }
}

extension View {
    /// Shows the notices over this view.
    func notices(_ notices: Notices) -> some View {
        overlay(alignment: .bottom) {
            if let notice = notices.current {
                Text(verbatim: notice.text)
                    .font(.subheadline)
                    .foregroundStyle(.canvas)
                    .padding(.horizontal, 16)
                    .padding(.vertical, 12)
                    .background(.fg, in: .rect(cornerRadius: Metric.corner))
                    .frame(maxWidth: Metric.content)
                    .padding(.horizontal, 16)
                    .padding(.bottom, 12)
                    .accessibilityHidden(true)
                    .allowsHitTesting(false)
                    .transition(.opacity)
            }
        }
        .animation(.easeOut(duration: 0.2), value: notices.current)
    }
}
