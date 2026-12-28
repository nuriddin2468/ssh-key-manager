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
    /// An automatic sync with the device of this name changed so much here, and
    /// left more to the user.
    case synced(String, changes: Int, waits: Bool)
    /// One ended as the first says that the second is lost.
    case asksLoss(by: String, String)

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
        case .synced(let peer, 0, _): String(localized: "Changes from \(peer) wait for you in My devices")
        case .synced(let peer, let changes, let waits):
            String(localized: "Synced with \(peer): \(changes) changes")
                + (waits ? "\n" + String(localized: "More changes wait for you in My devices") : "")
        case .asksLoss(let by, let device): String(localized: "\(by) says \(device) is lost")
        }
    }

    /// The screen of devices has more about it, for the user to decide.
    var opensDevices: Bool {
        switch self {
        case .synced(_, _, let waits): waits
        case .asksLoss: true
        default: false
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
            // Longer where there is something to press.
            try? await Task.sleep(for: .seconds(notice.opensDevices ? 10 : 4))
            if !Task.isCancelled { current = nil }
        }
    }

    func clear() {
        ending?.cancel()
        current = nil
    }
}

extension View {
    /// Shows the notices over this view, `above` what it has at the bottom.
    /// `open` goes to the screen of devices; `nil` where that is no way to go.
    func notices(_ notices: Notices, above: CGFloat = 0, open: (() -> Void)? = nil) -> some View {
        overlay(alignment: .bottom) {
            if let notice = notices.current {
                NoticeBar(
                    text: notice.text,
                    open: open.flatMap { open in
                        guard notice.opensDevices else { return nil }
                        return {
                            notices.clear()
                            open()
                        }
                    }
                )
                // More than twice as large as usual, and still not over all
                // of the screen.
                .dynamicTypeSize(...DynamicTypeSize.accessibility3)
                .padding(.bottom, above)
                .transition(.opacity)
            }
        }
        .animation(.easeOut(duration: 0.2), value: notices.current)
    }
}

private struct NoticeBar: View {
    let text: String
    let open: (() -> Void)?
    @Environment(\.dynamicTypeSize) private var size

    var body: some View {
        let layout =
            size.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 0)) : AnyLayout(HStackLayout(spacing: 16))
        layout {
            // VoiceOver says it as it comes, and reads it here only with
            // something to press.
            Text(verbatim: text).padding(.vertical, 12).accessibilityHidden(open == nil)
            if let open {
                Button(action: open) {
                    Text("Open").fontWeight(.semibold).foregroundStyle(.accentInverse)
                        .frame(minHeight: Metric.touch).contentShape(.rect)
                }
                .buttonStyle(.plain)
            }
        }
        .font(.subheadline)
        .foregroundStyle(.canvas)
        .padding(.horizontal, 16)
        .background(.fg, in: .rect(cornerRadius: Metric.corner))
        .frame(maxWidth: Metric.content)
        .padding(.horizontal, 16)
        .padding(.bottom, 12)
        .allowsHitTesting(open != nil)
    }
}
