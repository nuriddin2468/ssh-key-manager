import SshkmCore
import SwiftUI

/// One entry: what it holds, to read and copy.
struct EntryScreen: View {
    let session: VaultSession
    let place: Place
    let notices: Notices
    @State private var model: EntryModel
    @State private var asksToTrash = false

    init(id: String, session: VaultSession, place: Place, notices: Notices) {
        self.session = session
        self.place = place
        self.notices = notices
        _model = State(initialValue: EntryModel(id: id, session: session))
    }

    var body: some View {
        List {
            if let problem = model.problem {
                ErrorText(problem: problem).listRowBackground(Color.clear)
            }
            if let detail = model.detail {
                Section { fields(detail) }
                Section { move(detail.login) }
            }
        }
        .listSectionSpacing(20)
        .scrollContentBackground(.hidden)
        .background(.canvas)
        .overlay {
            if model.gone { Text("This entry is gone.").foregroundStyle(.muted) }
        }
        .navigationTitle(Text(verbatim: model.detail?.login.title ?? ""))
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            if let detail = model.detail, !detail.login.inTrash {
                Button("Edit") { place.draft = Draft(changing: detail) }
            }
        }
        .task(id: session.changes) { await model.load() }
        .task(id: model.detail) { await model.followCode() }
        .onDisappear { model.hidePassword() }
    }

    @ViewBuilder private func fields(_ detail: LoginDetail) -> some View {
        let login = detail.login
        if login.kind != .login, let what = login.subtitle {
            what.foregroundStyle(.muted).listRowBackground(Color.card)
        }
        if !login.username.isEmpty {
            FieldRow(label: "User name") {
                Text(verbatim: login.username).asWritten()
            } buttons: {
                copyButton("User name") { copy("User name", login.username) }
            }
        }
        if login.hasPassword {
            FieldRow(label: "Password", note: changed(detail)) {
                SecretText(text: model.password)
            } buttons: {
                let shown = model.password != nil
                IconButton(
                    label: shown ? Text("Hide \(String(localized: "Password"))") : Text("Show \(String(localized: "Password"))"),
                    icon: shown ? "eye.slash" : "eye"
                ) { model.togglePassword() }
                copyButton("Password") { Task { copySecret("Password", await model.readPassword()) } }
            }
        } else {
            FieldRow(label: "Password") { Text("No password saved") }
        }
        if login.hasOtp { code }
        if !login.url.isEmpty {
            FieldRow(label: "Website") {
                Text(verbatim: login.url).asWritten()
            } buttons: {
                copyButton("Website") { copy("Website", login.url) }
            }
        }
        if !detail.notes.isEmpty {
            FieldRow(label: "Notes") { Text(verbatim: detail.notes) }
        }
    }

    @ViewBuilder private var code: some View {
        if let code = model.code {
            FieldRow(label: "2FA code") {
                SecretText(text: code.halves, spoken: code.code.map(String.init).joined(separator: " "))
            } buttons: {
                Countdown(code: code)
                copyButton("2FA code") { Task { copySecret("2FA code", await model.readCode()) } }
            }
        } else {
            FieldRow(label: "2FA code") {
                if model.codeUnreadable {
                    Text("This 2FA code can’t be shown on the iPhone.")
                } else {
                    Text(verbatim: "— —")
                }
            }
        }
    }

    @ViewBuilder private func move(_ login: Login) -> some View {
        if login.inTrash {
            Text("In the recycle bin")
                .foregroundStyle(.muted)
                .listRowBackground(Color.card)
            Button("Restore") {
                Task { if await model.restore() { notices.show(.restored(login.title)) } }
            }
            .listRowBackground(Color.card)
        } else {
            Button("Move to recycle bin", role: .destructive) { asksToTrash = true }
                .foregroundStyle(.critical)
                .listRowBackground(Color.card)
                .confirmationDialog(
                    Text(plain: "Move “\(login.title)” to the recycle bin?"), isPresented: $asksToTrash, titleVisibility: .visible
                ) {
                    Button("Move to recycle bin", role: .destructive) {
                        Task { if await model.trash() { notices.show(.trashed(login.title)) } }
                    }
                } message: {
                    Text("You can restore it from the recycle bin.")
                }
        }
    }

    private func changed(_ detail: LoginDetail) -> Text? {
        guard let date = detail.passwordChanged.flatMap({ try? Date($0, strategy: .iso8601) }) else { return nil }
        return Text("Set \(date.formatted(.relative(presentation: .named)))")
    }

    private func copyButton(_ what: LocalizedStringResource, action: @escaping () -> Void) -> IconButton {
        IconButton(label: Text("Copy \(String(localized: what))"), icon: "square.on.square", action: action)
    }

    private func copy(_ what: LocalizedStringResource, _ text: String) {
        Clipboard.copy(text, secret: false)
        notices.show(.copied(what))
    }

    private func copySecret(_ what: LocalizedStringResource, _ text: String?) {
        guard let text else { return }
        Clipboard.copy(text, secret: true)
        notices.show(.copiedSecret(what))
    }
}
