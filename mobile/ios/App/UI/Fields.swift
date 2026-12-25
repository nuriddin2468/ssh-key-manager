import SwiftUI

/// What every field has: its label above, the box, and under it what went
/// wrong with it or else a hint.
struct FieldBox<Content: View>: View {
    let label: LocalizedStringResource
    var hint: LocalizedStringResource?
    var problem: Problem?
    let typing: Bool
    @ViewBuilder let content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(label)
                .font(.subheadline.weight(.medium))
                .foregroundStyle(.fg)
                .accessibilityHidden(true)
            content
                .background(.card, in: .rect(cornerRadius: Metric.corner))
                .overlay {
                    RoundedRectangle(cornerRadius: Metric.corner)
                        .strokeBorder(edge, lineWidth: typing || problem != nil ? 2 : 1)
                }
            if let problem {
                ErrorText(problem: problem)
            } else if let hint {
                Text(hint)
                    .font(.footnote)
                    .foregroundStyle(.muted)
            }
        }
    }

    private var edge: Color {
        if problem != nil { return .critical }
        return typing ? .accent1 : .faint
    }
}

/// A field for text that is no secret. `focus` is the screen's: which of its
/// fields is typed in.
struct PlainField<Field: Hashable>: View {
    let label: LocalizedStringResource
    @Binding var text: String
    let field: Field
    @FocusState.Binding var focus: Field?
    var prompt: LocalizedStringResource?
    var problem: Problem?
    var keyboard = UIKeyboardType.default
    /// Grows with its text, and Return starts a new line.
    var multiline = false

    var body: some View {
        FieldBox(label: label, problem: problem, typing: focus == field) {
            TextField(
                text: $text, prompt: (prompt.map { Text($0) } ?? Text(verbatim: "")).foregroundStyle(.muted),
                axis: multiline ? .vertical : .horizontal
            ) { EmptyView() }
            .accessibilityLabel(Text(label))
            .lineLimit(multiline ? 3...12 : 1...1)
            .focused($focus, equals: field)
            .keyboardType(keyboard)
            .textInputAutocapitalization(keyboard == .default ? .sentences : .never)
            .autocorrectionDisabled()
            .submitLabel(multiline ? .return : .next)
            .foregroundStyle(.fg)
            .padding(.horizontal, 14)
            .padding(.vertical, multiline ? 14 : 0)
            .frame(minHeight: 50)
            .contentShape(.rect)
            .onTapGesture { focus = field }
        }
    }
}

/// A field for a secret, hidden until the user shows it, and always while
/// the screen is recorded or mirrored. Shown, it is a plain field without
/// suggestions, so the keyboard learns nothing from it.
struct SecretField<Field: Hashable>: View {
    let label: LocalizedStringResource
    @Binding var text: String
    let field: Field
    @FocusState.Binding var focus: Field?
    var hint: LocalizedStringResource?
    var problem: Problem?
    var submitLabel: SubmitLabel = .done
    @Environment(\.isSceneCaptured) private var captured
    @State private var shown = false

    private var typing: Bool { focus == field }

    var body: some View {
        FieldBox(label: label, hint: hint, problem: problem, typing: typing) {
            HStack(spacing: 0) {
                input
                    .focused($focus, equals: field)
                    .submitLabel(submitLabel)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .accessibilityLabel(Text(label))
                    .padding(.leading, 14)
                    .frame(minHeight: 50)
                IconButton(
                    label: shown ? Text("Hide \(String(localized: label))") : Text("Show \(String(localized: label))"),
                    icon: shown ? "eye.slash" : "eye"
                ) {
                    let wasTyping = typing
                    shown.toggle()
                    // The input is another one now: the keyboard stays.
                    if wasTyping { Task { focus = field } }
                }
            }
        }
    }

    @ViewBuilder private var input: some View {
        if shown && !captured {
            TextField(text: $text) { EmptyView() }
                .font(.body.monospaced())
        } else {
            SecureField(text: $text) { EmptyView() }
        }
    }
}
