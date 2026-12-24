import SshkmCore
import SwiftUI

/// The open vault: its logins by title and user name, no secret among them.
struct LoginsScreen: View {
    let session: VaultSession
    let logins: [Login]

    var body: some View {
        NavigationStack {
            List(logins, id: \.id) { login in
                VStack(alignment: .leading, spacing: 2) {
                    Text(login.title).foregroundStyle(.fg)
                    if !login.username.isEmpty {
                        Text(login.username).font(.subheadline).foregroundStyle(.muted)
                    }
                }
                .accessibilityElement(children: .combine)
                .listRowBackground(Color.card)
            }
            .scrollContentBackground(.hidden)
            .background(.canvas)
            .overlay {
                if logins.isEmpty { ContentUnavailableView("No passwords yet", systemImage: "key") }
            }
            .navigationTitle("Passwords")
            .toolbar {
                Button("Lock", systemImage: "lock") {
                    Task { await session.lock() }
                }
            }
        }
    }
}
