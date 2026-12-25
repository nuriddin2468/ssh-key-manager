import SshkmCore
import SwiftUI

/// Before a computer's vault replaces the one here: what goes with it, and the
/// user's yes. Nothing connects before that.
struct ReplaceScreen: View {
    let app: AppModel
    @State private var ahead: StartOverAhead?
    @State private var problem: Problem?

    var body: some View {
        FormScreen(
            title: "Replace this iPhone’s vault?",
            text: "Two vaults can’t be merged. This one is deleted for good once the computer’s opens here."
        ) {
            if let ahead {
                if !ahead.onlyHere.isEmpty { OnlyHereCard(items: ahead.onlyHere) }
                if !ahead.elsewhere.isEmpty { ElsewhereCard(ahead: ahead) }
                ConfirmFields(
                    session: app.home.session, reason: String(localized: "Replace this iPhone’s vault"),
                    confirmed: start
                )
            } else if let problem {
                ErrorText(problem: problem)
                BusyButton(title: "Try again", busy: false) { Task { await look() } }
            } else {
                ProgressView()
            }
        }
        .navigationBarTitleDisplayMode(.inline)
        .task { await look() }
    }

    private func look() async {
        problem = nil
        do {
            ahead = try await app.ahead()
        } catch {
            // What isn't the vault's is the device key's.
            problem = error is CoreError ? Problem(error) : .deviceKey
        }
    }

    private func start(_: Authorization) async -> Problem? {
        do { try await app.replace() } catch { return .storage }
        // Whoever keeps the vault is back in Settings.
        app.home.place.path.removeAll { $0 == .replace }
        return nil
    }
}

/// What no other device of the user's has, by kind; the first of a long list
/// until the user asks for the rest.
private struct OnlyHereCard: View {
    let items: [OnlyHere]
    @State private var showsAll = false

    private static let first = 10

    var body: some View {
        let shown = showsAll || items.count <= Self.first ? items : Array(items.prefix(Self.first))
        VStack(alignment: .leading, spacing: 16) {
            VStack(alignment: .leading, spacing: 4) {
                Text("Only on this iPhone: \(items.count)")
                    .font(.headline)
                    .foregroundStyle(.fg)
                    .accessibilityAddTraits(.isHeader)
                Text("Need any of it? Enter it on your computer first.")
                    .font(.subheadline)
                    .foregroundStyle(.muted)
            }
            ForEach(OnlyHereKind.allCases, id: \.self) { kind in
                let ofKind = shown.filter { $0.kind == kind }
                if !ofKind.isEmpty {
                    VStack(alignment: .leading, spacing: 6) {
                        Text(kind.label(items.count { $0.kind == kind }))
                            .font(.subheadline)
                            .foregroundStyle(.muted)
                            .accessibilityAddTraits(.isHeader)
                        ForEach(ofKind.indices, id: \.self) { index in
                            name(of: ofKind[index]).foregroundStyle(.fg)
                        }
                    }
                }
            }
            if shown.count < items.count {
                TextButton(title: "Show all \(items.count)") { showsAll = true }
            }
        }
        .padding(20)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.card, in: .rect(cornerRadius: Metric.corner))
    }

    private func name(of item: OnlyHere) -> Text {
        let title = item.title.isEmpty ? String(localized: "Untitled") : item.title
        return item.changed ? Text(plain: "\(title) · differs elsewhere") : Text(verbatim: title)
    }
}

/// Whether the user's other devices have the rest, and since when.
private struct ElsewhereCard: View {
    let ahead: StartOverAhead

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            if ahead.onlyHere.isEmpty {
                Text("Your other devices had every password, environment and project.").foregroundStyle(.fg)
            }
            Text(plain: "Last synced with: \(devices)").font(.subheadline).foregroundStyle(.muted)
        }
        .padding(20)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.card, in: .rect(cornerRadius: Metric.corner))
        .accessibilityElement(children: .combine)
    }

    private var devices: String {
        ahead.elsewhere.map { device in
            guard let synced = SyncTime.ago(device.synced) else { return device.name }
            return "\(device.name) (\(synced))"
        }
        .formatted(.list(type: .and, width: .narrow))
    }
}

extension OnlyHereKind: @retroactive CaseIterable {
    /// In the order the core lists them.
    public static let allCases: [OnlyHereKind] = [.login, .environment, .shared, .project, .contact]

    func label(_ count: Int) -> LocalizedStringResource {
        switch self {
        case .login: "Passwords · \(count)"
        case .environment: "Environments · \(count)"
        case .shared: "Shared values · \(count)"
        case .project: "Projects · \(count)"
        case .contact: "Paired computers · \(count)"
        }
    }
}

/// A computer's vault on its way to replace the one here, which stays until
/// the new one has opened.
struct ReplacingScreen: View {
    let app: AppModel
    let next: VaultHome
    /// What came. Kept here: its session goes on while the vault takes its
    /// place.
    @State private var received: ReceivedVault?

    var body: some View {
        Group {
            if let received {
                ReceivedScreen(session: next.session, vault: received, replacing: app)
            } else {
                NavigationStack { PairingScreen(pairing: next.pairing, replacing: app) }
            }
        }
        .onChange(of: next.session.state, initial: true) {
            if case .received(let vault) = next.session.state { received = vault }
        }
    }
}
