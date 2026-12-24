import SshkmCore
import SwiftUI

/// The app's icon over a form.
struct AppTile: View {
    var body: some View {
        Image(.appTile)
            .resizable()
            .frame(width: 64, height: 64)
            .clipShape(.rect(cornerRadius: 15, style: .continuous))
            .accessibilityHidden(true)
    }
}

/// A screen of one form: the tile, a heading, and what is under it. It
/// scrolls when the keyboard or large text leaves no room.
struct FormScreen<Content: View>: View {
    let title: LocalizedStringResource
    let text: LocalizedStringResource
    @ViewBuilder let content: Content

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                AppTile()
                VStack(alignment: .leading, spacing: 8) {
                    Text(title)
                        .font(.title2.bold())
                        .foregroundStyle(.fg)
                        .accessibilityAddTraits(.isHeader)
                    Text(text)
                        .foregroundStyle(.muted)
                }
                content
            }
            .frame(maxWidth: Metric.content, alignment: .leading)
            .padding(.horizontal, 20)
            .padding(.vertical, 24)
            .frame(maxWidth: .infinity)
        }
        .scrollBounceBehavior(.basedOnSize)
        .scrollDismissesKeyboard(.interactively)
        .background(.canvas)
        // What scrolls away goes behind this, not behind the clock.
        .safeAreaInset(edge: .top, spacing: 0) {
            Color.clear.frame(height: 0).background(.canvas)
        }
    }
}

/// A field for a secret, hidden until the user shows it. Shown, it is a
/// plain field without suggestions, so the keyboard learns nothing from it.
/// `focus` is the screen's: which of its fields is typed in.
struct SecretField<Field: Hashable>: View {
    let label: LocalizedStringResource
    @Binding var text: String
    let field: Field
    @FocusState.Binding var focus: Field?
    var submitLabel: SubmitLabel = .done
    @State private var shown = false

    private var typing: Bool { focus == field }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(label)
                .font(.subheadline.weight(.medium))
                .foregroundStyle(.fg)
                .accessibilityHidden(true)
            HStack(spacing: 0) {
                input
                    .focused($focus, equals: field)
                    .submitLabel(submitLabel)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .accessibilityLabel(Text(label))
                    .padding(.leading, 14)
                    .frame(minHeight: 50)
                Button {
                    let wasTyping = typing
                    shown.toggle()
                    // The input is another one now: the keyboard stays.
                    if wasTyping { Task { focus = field } }
                } label: {
                    Image(systemName: shown ? "eye.slash" : "eye")
                        .foregroundStyle(.muted)
                        // Larger, it would leave the field no room.
                        .dynamicTypeSize(...DynamicTypeSize.accessibility1)
                        .frame(minWidth: Metric.touch + 4, minHeight: 50)
                        .contentShape(.rect)
                }
                .accessibilityLabel(shown ? Text("Hide \(String(localized: label))") : Text("Show \(String(localized: label))"))
            }
            .background(.card, in: .rect(cornerRadius: Metric.corner))
            .overlay {
                RoundedRectangle(cornerRadius: Metric.corner)
                    .strokeBorder(typing ? .accent1 : .faint, lineWidth: typing ? 2 : 1)
            }
        }
    }

    @ViewBuilder private var input: some View {
        if shown {
            TextField(text: $text) { EmptyView() }
                .font(.body.monospaced())
        } else {
            SecureField(text: $text) { EmptyView() }
        }
    }
}

/// How strong a new password is: four bars and the word for it, so that
/// colour isn't the only sign.
struct StrengthMeter: View {
    /// zxcvbn's score, 0 to 4.
    let score: Int

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 4) {
                ForEach(1...4, id: \.self) { bar in
                    Capsule()
                        .fill(bar <= max(score, 1) ? StrengthColor.of(score) : .faint.opacity(0.35))
                        .frame(height: 4)
                }
            }
            Text(word)
                .font(.footnote)
                .foregroundStyle(.muted)
        }
        .accessibilityElement(children: .combine)
    }

    private var word: LocalizedStringResource {
        switch score {
        case ...2: "Easy to guess. Add a word or two."
        case 3: "Good password"
        default: "Strong password"
        }
    }
}

/// The screen's main button. While its work goes on it shows that and takes
/// no taps.
struct BusyButton: View {
    let title: LocalizedStringResource
    let busy: Bool
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            ZStack {
                Text(title)
                    .fontWeight(.semibold)
                    .opacity(busy ? 0 : 1)
                if busy {
                    ProgressView().tint(.accentInk)
                }
            }
            .foregroundStyle(.accentInk)
            .multilineTextAlignment(.center)
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
            .frame(maxWidth: .infinity, minHeight: 50)
            .background(.accent1, in: .rect(cornerRadius: Metric.corner))
        }
        .buttonStyle(.plain)
        .disabled(busy)
    }
}

/// What went wrong, read out as it appears.
struct ErrorText: View {
    let problem: Problem

    var body: some View {
        Label {
            Text(problem.message)
        } icon: {
            Image(systemName: "exclamationmark.circle.fill")
        }
        .font(.subheadline)
        .foregroundStyle(.critical)
        .onAppear { announce() }
        .onChange(of: problem) { announce() }
    }

    private func announce() {
        AccessibilityNotification.Announcement(String(localized: problem.message)).post()
    }
}

/// Covers the app while it isn't in front.
struct PrivacyCover: View {
    var body: some View {
        ZStack {
            Color.canvas.ignoresSafeArea()
            AppTile()
        }
    }
}
