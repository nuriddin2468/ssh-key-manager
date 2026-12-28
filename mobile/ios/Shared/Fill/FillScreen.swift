import SshkmCore
import SwiftUI

/// The sheet of the AutoFill extension, over the app that asks for a login.
struct FillScreen: View {
    let model: FillModel
    /// The app under the sheet isn't in front, and iOS may take a picture of it.
    @State private var covered = false

    var body: some View {
        NavigationStack {
            Group {
                switch model.state {
                case .working: Color.canvas.ignoresSafeArea()
                case .choosing(let choice): ChoiceList(model: model, choice: choice)
                case .stopped(let stop): StopScreen(model: model, stop: stop)
                }
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button { model.cancel() } label: { Text(isOver ? "Close" : "Cancel") }
                }
            }
        }
        .modifier(Asks(model: model))
        .overlay { if covered { PrivacyCover() } }
        .tint(.accent1)
        .task { await model.start() }
        .onReceive(Use.all) { _ in model.used() }
        .onReceive(NotificationCenter.default.publisher(for: .NSExtensionHostWillResignActive)) { _ in covered = true }
        .onReceive(NotificationCenter.default.publisher(for: .NSExtensionHostDidBecomeActive)) { _ in covered = false }
        .onReceive(NotificationCenter.default.publisher(for: .NSExtensionHostDidEnterBackground)) { _ in model.cancel() }
    }

    /// Nothing is left to call off.
    private var isOver: Bool { if case .stopped(let stop) = model.state { !stop.passes } else { false } }
}

/// Whether to fill a login that is saved for another site, or where the app
/// can't tell the site.
private struct Asks: ViewModifier {
    let model: FillModel

    func body(content: Content) -> some View {
        content.alert(title, isPresented: isAsked, presenting: model.question) { _ in
            Button("Don’t fill", role: .cancel) { model.dontFill() }
            Button("Fill anyway") { Task { await model.fillAnyway() } }
        } message: { question in
            if question.host == nil {
                Text("The app can’t tell which website this is. Fill only if you’re sure.")
            } else if question.savedFor.isEmpty {
                Text("It has no website saved, so the app can’t check this one. Fill only if you’re sure.")
            } else {
                Text(
                    plain:
                        "It’s saved for \(question.savedFor), not this site. Look-alike sites steal logins this way. Fill only if you’re sure."
                )
            }
        }
    }

    private var title: Text {
        guard let question = model.question else { return Text(verbatim: "") }
        let name = question.title.isEmpty ? String(localized: "Untitled") : question.title
        guard let host = question.host else { return Text(plain: "Fill your login for \(name)?") }
        return Text(plain: "Fill your login for \(name) on \(host)?")
    }

    /// It goes only with an answer, which its buttons give.
    private var isAsked: Binding<Bool> { .constant(model.question != nil) }
}

private struct ChoiceList: View {
    let model: FillModel
    let choice: FillChoice
    @State private var query = ""

    var body: some View {
        // Those that belong there show first while nothing is searched for.
        let searched = !query.allSatisfy(\.isWhitespace)
        let suggested = searched ? [] : choice.suggested
        let others = searched ? (choice.suggested + choice.others).matching(query) : choice.others
        List {
            if choice.missing {
                Section { Note(text: "This login is no longer in the vault.") }.listRowInsets(EdgeInsets())
            }
            if !suggested.isEmpty { section("Suggested", suggested) }
            if !others.isEmpty { section(suggested.isEmpty ? nil : "All logins", others) }
        }
        .listSectionSpacing(20)
        .scrollContentBackground(.hidden)
        .background(.canvas)
        .overlay {
            if searched, others.isEmpty {
                EmptyNote("Nothing matches “\(query.trimmingCharacters(in: .whitespaces))”.")
            } else if suggested.isEmpty, others.isEmpty {
                EmptyNote("No logins in the vault yet.")
            }
        }
        .searchable(
            text: $query, placement: .navigationBarDrawer(displayMode: .always), prompt: "Title, user name or website"
        )
        .autocorrectionDisabled()
        .textInputAutocapitalization(.never)
        .navigationTitle("Choose a login")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar { if let host = choice.host { ToolbarItem(placement: .principal) { FillTitle(host: host) } } }
    }

    private func section(_ title: LocalizedStringResource?, _ logins: [Login]) -> some View {
        Section {
            ForEach(logins, id: \.id) { login in
                Button {
                    Task { await model.picked(login.id) }
                } label: {
                    LoginRow(login: login, site: autofillSite(address: login.url)).contentShape(.rect)
                }
                .listRowBackground(Color.card)
            }
        } header: {
            if let title { Text(title).foregroundStyle(.muted).textCase(nil) }
        }
    }
}

/// Says also whom the login is for. Of a long name the end stays, which is what
/// a look-alike site can't have.
private struct FillTitle: View {
    let host: String

    var body: some View {
        VStack(spacing: 0) {
            Text("Choose a login").font(.headline).foregroundStyle(.fg)
            Text(verbatim: host).font(.caption).foregroundStyle(.muted).truncationMode(.head)
        }
        .lineLimit(1)
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(.isHeader)
    }
}

private struct StopScreen: View {
    let model: FillModel
    let stop: FillStop

    private var namesHost: Bool { if case .insecure = stop { true } else { false } }

    var body: some View {
        FormScreen(title: stop.title, text: stop.text) {
            if stop.passes {
                BusyButton(title: "Try again", busy: false) { Task { await model.start() } }
            }
        }
        .asWritten(namesHost)
    }
}
