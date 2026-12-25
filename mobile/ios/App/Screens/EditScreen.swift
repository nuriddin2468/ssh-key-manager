import SwiftUI

/// A new entry, or an existing one to change, in a sheet.
struct EditScreen: View {
    private enum Field { case title, username, password, website, otp, notes }
    private static let top = "top"

    @Bindable var draft: Draft
    let session: VaultSession
    /// Gets the entry's id.
    let onSaved: (String) -> Void
    @Environment(\.dismiss) private var dismiss
    @FocusState private var focus: Field?
    @State private var generates = false
    @State private var asksToDiscard = false

    var body: some View {
        NavigationStack {
            ScrollViewReader { scroll in
                ScrollView {
                    form
                        .frame(maxWidth: Metric.content, alignment: .leading)
                        .padding(20)
                        .frame(maxWidth: .infinity)
                }
                .onChange(of: draft.problem) { _, problem in
                    switch problem {
                    case nil: break
                    case .emptyTitle: focus = .title
                    case .badOtp: focus = .otp
                    default: withAnimation { scroll.scrollTo(Self.top, anchor: .top) }
                    }
                }
            }
            .scrollDismissesKeyboard(.interactively)
            .background(.canvas)
            .navigationTitle(draft.entry == nil ? "New entry" : "Edit entry")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { bar }
            .navigationDestination(isPresented: $generates) {
                GeneratorScreen { password in
                    draft.password = password
                    generates = false
                }
            }
        }
        .interactiveDismissDisabled(draft.changed || draft.saving)
        .alert("This entry changed on another device", isPresented: .constant(!draft.clashes.isEmpty)) {
            Button("Save mine") {
                draft.goOn()
                save()
            }
            if !clashing.isEmpty { Button("Take the other version") { draft.takeTheirs() } }
            Button("Keep editing", role: .cancel) { draft.goOn() }
        } message: {
            Text(verbatim: whatClashes)
        }
    }

    @ToolbarContentBuilder private var bar: some ToolbarContent {
        ToolbarItem(placement: .cancellationAction) {
            Button("Cancel") {
                if draft.changed { asksToDiscard = true } else { dismiss() }
            }
            .disabled(draft.saving)
            .confirmationDialog("Discard unsaved changes?", isPresented: $asksToDiscard, titleVisibility: .visible) {
                Button("Discard changes", role: .destructive) { dismiss() }
                Button("Keep editing", role: .cancel) {}
            }
        }
        ToolbarItem(placement: .confirmationAction) {
            if draft.saving {
                ProgressView()
            } else {
                Button("Save", action: save)
            }
        }
    }

    private var whatClashes: String {
        var lines: [String] = []
        if !clashing.isEmpty {
            let fields = clashing.formatted(.list(type: .and, width: .narrow))
            lines.append(
                String(
                    localized:
                        "Changed on both: \(fields). If you save yours, the other stays among the entry’s earlier versions."
                )
            )
        }
        if draft.clashes.contains(.bin) {
            lines.append(String(localized: "It’s in the recycle bin now. Saving brings it back."))
        }
        return lines.joined(separator: "\n\n")
    }

    /// The fields changed both here and on another device.
    private var clashing: [String] {
        draft.clashes.compactMap { clash -> LocalizedStringResource? in
            switch clash {
            case .title: "Title"
            case .username: "User name"
            case .password: "Password"
            case .website: "Website"
            case .otp: "2FA secret"
            case .notes: "Notes"
            case .bin: nil
            }
        }
        .map { String(localized: $0) }
    }

    private var form: some View {
        VStack(alignment: .leading, spacing: 20) {
            if let problem = draft.problem, problem != .emptyTitle, problem != .badOtp {
                ErrorText(problem: problem).id(Self.top)
            }
            PlainField(
                label: "Title", text: $draft.title, field: .title, focus: $focus, prompt: "e.g. GitHub",
                problem: draft.problem == .emptyTitle ? .emptyTitle : nil
            )
            .onSubmit { focus = .username }
            PlainField(
                label: "User name", text: $draft.username, field: .username, focus: $focus, keyboard: .emailAddress
            )
            .onSubmit { focus = .password }
            VStack(alignment: .leading, spacing: 4) {
                let has = draft.entry?.hasPassword == true
                SecretField(
                    label: has ? "New password" : "Password", text: $draft.password, field: .password, focus: $focus,
                    hint: has ? "Leave empty to keep the current password." : nil, submitLabel: .next
                )
                .onSubmit { focus = .website }
                TextButton(title: "Generate password", icon: "dice") { generates = true }
            }
            PlainField(label: "Website", text: $draft.website, field: .website, focus: $focus, keyboard: .URL)
                .onSubmit { focus = asksForOtp ? .otp : .notes }
            otp
            PlainField(label: "Notes", text: $draft.notes, field: .notes, focus: $focus, multiline: true)
        }
        .disabled(draft.saving)
    }

    private var asksForOtp: Bool { draft.entry?.hasOtp != true || draft.otpChoice == .replace }

    @ViewBuilder private var otp: some View {
        if draft.entry?.hasOtp == true {
            FieldBox(
                label: "2FA secret", hint: draft.otpChoice == .remove ? "The 2FA secret is removed when you save." : nil,
                typing: false
            ) {
                Menu {
                    Picker("2FA secret", selection: $draft.otpChoice) {
                        ForEach(Draft.OtpChoice.allCases, id: \.self) { Text(name(of: $0)) }
                    }
                    .pickerStyle(.inline)
                    .labelsHidden()
                } label: {
                    HStack {
                        Text(name(of: draft.otpChoice)).foregroundStyle(.fg).multilineTextAlignment(.leading)
                        Spacer()
                        Image(systemName: "chevron.up.chevron.down").foregroundStyle(.accent1)
                    }
                    .padding(.horizontal, 14)
                    .frame(maxWidth: .infinity, minHeight: 50)
                    .contentShape(.rect)
                }
                .accessibilityLabel("2FA secret")
                .accessibilityValue(Text(name(of: draft.otpChoice)))
            }
        }
        if asksForOtp {
            SecretField(
                label: "2FA secret", text: $draft.otp, field: .otp, focus: $focus,
                hint: "Paste the otpauth:// link or the setup key the site shows.",
                problem: draft.problem == .badOtp ? .badOtp : nil, submitLabel: .next
            )
            .onSubmit { focus = .notes }
        }
    }

    private func name(of choice: Draft.OtpChoice) -> LocalizedStringResource {
        switch choice {
        case .keep: "Keep current"
        case .replace: "Replace"
        case .remove: "Remove"
        }
    }

    private func save() {
        focus = nil
        Task {
            if let id = await draft.save(in: session) { onSaved(id) }
        }
    }
}
