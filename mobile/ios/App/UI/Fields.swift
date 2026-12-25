import SshkmCore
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
            Text(plain: label)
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
                Text(plain: hint)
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
            .accessibilityLabel(Text(plain: label))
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
    var prompt: String?
    var problem: Problem?
    var submitLabel: SubmitLabel = .done
    /// Shown, it takes as many lines as it needs. Return is then the text's:
    /// it doesn't submit.
    var wraps = false
    @State var shown = false
    // The core has an `Environment` too.
    @SwiftUI.Environment(\.isSceneCaptured) private var captured

    private var typing: Bool { focus == field }

    var body: some View {
        FieldBox(label: label, hint: hint, problem: problem, typing: typing) {
            HStack(spacing: 0) {
                input
                    .focused($focus, equals: field)
                    .submitLabel(submitLabel)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    // Said to be for one-time codes, or iOS takes a new master
                    // password for an account's and offers to make one, kept in
                    // Apple's Passwords.
                    .textContentType(.oneTimeCode)
                    .accessibilityLabel(Text(plain: label))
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
            TextField(text: $text, prompt: placeholder, axis: wraps ? .vertical : .horizontal) { EmptyView() }
                .font(.body.monospaced())
                .asWritten()
                .padding(.vertical, wraps ? 14 : 0)
        } else {
            SecureField(text: $text, prompt: placeholder) { EmptyView() }
        }
    }

    private var placeholder: Text? {
        prompt.map { Text(verbatim: $0).foregroundStyle(.muted) }
    }
}

/// A new master password as typed, twice.
struct NewMaster: Equatable {
    var first = ""
    var again = ""
}

/// The fields a screen with a new master password has.
enum MasterField { case recoveryKey, master, again }

/// The fields for a new master password: what makes a good one, and then how
/// strong it is.
struct NewMasterFields: View {
    var label: LocalizedStringResource = "Master password"
    var labelAgain: LocalizedStringResource = "Repeat master password"
    @Binding var typed: NewMaster
    @FocusState.Binding var focus: MasterField?
    let submit: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            SecretField(
                label: label, text: $typed.first, field: .master, focus: $focus,
                hint: typed.first.isEmpty ? "A few unrelated words are strong and easy to remember." : nil,
                submitLabel: .next
            )
            .onSubmit { focus = .again }
            if !typed.first.isEmpty { StrengthMeter(score: Strength.of(typed.first)) }
        }
        SecretField(label: labelAgain, text: $typed.again, field: .again, focus: $focus)
            .onSubmit(submit)
    }
}

/// Makes sure it is the user before something that can't be undone: with Face
/// ID or Touch ID where it opens the vault, or with the master password.
struct ConfirmFields: View {
    private enum Field { case master }

    let session: VaultSession
    /// What the question for the face or finger says.
    let reason: String
    /// It is the user, and this is their yes for the core. Says what went wrong
    /// then, if anything did.
    let confirmed: (Authorization) async -> Problem?
    @FocusState private var focus: Field?
    @State private var typing = false
    @State private var master = ""
    @State private var busy = false
    @State private var problem: Problem?

    var body: some View {
        if let kind = session.device.biometry?.kind, session.device.status == .ready, !typing {
            if let problem { ErrorText(problem: problem) }
            BusyButton(title: "Continue with \(kind.name)", busy: busy) {
                confirm {
                    try await session.confirmWithDevice(reason, confirmed)
                } refused: {
                    type()
                }
            }
            TextButton(title: "Use master password", action: type).disabled(busy)
        } else {
            SecretField(label: "Master password", text: $master, field: .master, focus: $focus)
                .onSubmit(submit)
                .onChange(of: master) { if !master.isEmpty { problem = nil } }
                .onChange(of: session.idles) { master = "" }
            if let problem { ErrorText(problem: problem) }
            BusyButton(title: "Continue", busy: busy, action: submit)
        }
    }

    private func type() {
        typing = true
        focus = .master
    }

    private func submit() {
        guard !master.isEmpty else {
            problem = .emptyMaster
            return
        }
        let typed = master
        // A wrong one goes too: it is typed again from the start.
        master = ""
        confirm {
            try await session.confirm(typed, confirmed)
        } refused: {
            focus = .master
        }
    }

    private func confirm(_ check: @escaping () async throws -> Problem?, refused: @escaping () -> Void) {
        guard !busy else { return }
        busy = true
        problem = nil
        Task {
            defer { busy = false }
            do { problem = try await check() } catch {
                problem = .telling(error)
                refused()
            }
        }
    }
}
