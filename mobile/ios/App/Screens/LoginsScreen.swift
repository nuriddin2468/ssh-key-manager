import SshkmCore
import SwiftUI

/// The open vault: its entries by title and user name, no secret among them.
struct LoginsScreen: View {
    let app: AppModel
    let session: VaultSession
    let contents: VaultContents
    @Bindable var place: Place
    let notices: Notices
    /// The height of the search field where iOS has it at the bottom.
    private var searchBar: CGFloat {
        if #available(iOS 26, *), place.path.isEmpty { 60 } else { 0 }
    }
    /// Of the list's cards, on both sides.
    private static let margin: CGFloat = 16

    var body: some View {
        let list = LoginList(contents, filter: place.filter, query: place.query)
        let hasCard = session.isKeyUnsaved || session.device.offered
        NavigationStack(path: $place.path) {
            List {
                // One at a time, what matters more first.
                if session.isKeyUnsaved {
                    Section { UnsavedKeyCard(session: session) }
                } else if session.device.offered, let kind = session.device.biometry?.kind {
                    Section { DeviceUnlockOffer(session: session, notices: notices, kind: kind) }
                }
                Section {
                    ForEach(list.shown, id: \.id) { login in
                        NavigationLink(value: Place.Step.entry(login.id)) { LoginRow(login: login) }
                            .listRowBackground(Color.card)
                    }
                } header: {
                    // A row would cut them off at the card's edge.
                    if list.chips.count > 1 { chips(list) }
                }
                // Under a card, which large text makes as tall as the screen.
                if hasCard, list.shown.isEmpty {
                    Section { empty(list).frame(maxWidth: .infinity).listRowBackground(Color.clear) }
                }
            }
            .scrollContentBackground(.hidden)
            .background(.canvas)
            .overlay { if !hasCard, list.shown.isEmpty { empty(list) } }
            .searchable(text: $place.query, prompt: "Title, user name or website")
            .autocorrectionDisabled()
            .textInputAutocapitalization(.never)
            .navigationTitle("Passwords")
            .toolbar { bar }
            .navigationDestination(for: Place.Step.self) { step in
                switch step {
                case .entry(let id): EntryScreen(id: id, session: session, place: place, notices: notices)
                case .generator: GeneratorScreen(notices: notices)
                case .devices: DevicesScreen(model: app.home.devices, place: place, notices: notices)
                case .addAgain: PairingScreen(pairing: app.home.pairing)
                case .loss(let question):
                    LossScreen(
                        question: question, model: app.home.devices, session: session, place: place, notices: notices
                    )
                case .afterLoss(let name): AfterLossScreen(name: name, place: place)
                case .settings: SettingsScreen(session: session)
                case .replace: ReplaceScreen(app: app)
                }
            }
        }
        // The screen of devices says it itself.
        .notices(notices, above: searchBar, open: place.path.last == .devices ? nil : { place.path = [.devices] })
        // This iPhone is added again by a computer's code.
        .onChange(of: place.path, initial: true) {
            app.home.auto.hold(.code, place.path.contains(.addAgain))
        }
        .sheet(item: draft) { draft in
            EditScreen(draft: draft, session: session) { id in
                place.draft = nil
                if draft.entry == nil { place.path = [.entry(id)] }
            }
            .notices(notices)
        }
    }

    /// The sheet goes with this screen when the vault locks, and says so by
    /// emptying this. The draft stays for when the vault opens.
    private var draft: Binding<Draft?> {
        Binding {
            place.draft
        } set: { draft in
            if case .unlocked = session.state { place.draft = draft }
        }
    }

    @ToolbarContentBuilder private var bar: some ToolbarContent {
        ToolbarItem(placement: .topBarLeading) {
            Button("Lock", systemImage: "lock") {
                Task { await session.lock() }
            }
        }
        ToolbarItemGroup(placement: .topBarTrailing) {
            Menu("More options", systemImage: "ellipsis") {
                Button("My devices", systemImage: "laptopcomputer.and.iphone") { place.path.append(.devices) }
                Button("Password generator", systemImage: "dice") { place.path.append(.generator) }
                Button("Settings", systemImage: "gearshape") { place.path.append(.settings) }
            }
            Button("Add entry", systemImage: "plus") { place.draft = Draft() }
        }
    }

    private func chips(_ list: LoginList) -> some View {
        ScrollView(.horizontal) {
            HStack(spacing: 8) {
                ForEach(list.chips, id: \.self) { chip in
                    let project = contents.projects.first { chip == .project($0.id) }
                    FilterChip(title: title(of: chip), dot: project?.color.tone, chosen: chip == list.filter) {
                        place.filter = chip
                    }
                }
            }
        }
        .scrollIndicators(.hidden)
        .contentMargins(.horizontal, Self.margin, for: .scrollContent)
        .padding(.horizontal, -Self.margin)
        .textCase(nil)
        .listRowInsets(EdgeInsets(top: 0, leading: 0, bottom: 8, trailing: 0))
    }

    private func title(of chip: LoginFilter) -> Text {
        switch chip {
        case .all: Text("All")
        case .otp: Text("2FA")
        case .project(let id): Text(verbatim: contents.projects.first { $0.id == id }?.name ?? "")
        case .group(let path): Text(verbatim: path)
        case .trash: Text("Recycle bin")
        }
    }

    @ViewBuilder private func empty(_ list: LoginList) -> some View {
        let query = place.query.trimmingCharacters(in: .whitespaces)
        if !query.isEmpty {
            EmptyNote("Nothing matches “\(query)”.")
        } else if list.filter == .trash {
            EmptyNote("The recycle bin is empty.")
        } else if list.filter != .all {
            EmptyNote("Nothing here yet.")
        } else {
            ContentUnavailableView {
                Label("No passwords yet", systemImage: "key")
            } actions: {
                TextButton(title: "Add entry") { place.draft = Draft() }
            }
        }
    }
}

/// Why a list is empty.
private struct EmptyNote: View {
    private let text: LocalizedStringResource

    init(_ text: LocalizedStringResource) { self.text = text }

    var body: some View {
        Text(plain: text)
            .foregroundStyle(.muted)
            .multilineTextAlignment(.center)
            .padding(.horizontal, 32)
    }
}

private struct LoginRow: View {
    let login: Login
    // The core has an `Environment` too.
    @SwiftUI.Environment(\.dynamicTypeSize) private var size

    var body: some View {
        let large = size.isAccessibilitySize
        HStack(spacing: 12) {
            // The largest text needs the room.
            if !large { Monogram(title: login.title) }
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: login.title).foregroundStyle(.fg)
                if let subtitle = login.subtitle {
                    subtitle.font(.subheadline).foregroundStyle(.muted)
                }
                if large { badge }
            }
            .lineLimit(large ? 3 : 1)
            Spacer(minLength: 0)
            if !large { badge }
        }
        // From the text on, not from under the tile.
        .alignmentGuide(.listRowSeparatorLeading) { $0[.leading] + (large ? 0 : 52) }
        .accessibilityElement(children: .combine)
    }

    @ViewBuilder private var badge: some View {
        if login.hasOtp { Badge(text: "2FA", spoken: "Has a 2FA code") }
    }
}

extension Login {
    /// The second line of an entry: what it opens, or whose it is.
    var subtitle: Text? {
        switch kind {
        case .host: Text(plain: "Server password · \(host ?? "")")
        case .key: Text("Key passphrase")
        case .login: username.isEmpty ? (url.isEmpty ? nil : Text(verbatim: url)) : Text(verbatim: username)
        }
    }
}
