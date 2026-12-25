import SshkmCore
import SwiftUI

/// What came from a computer, before this iPhone keeps it: a code that someone
/// else showed could have brought their vault.
struct ReceivedScreen: View {
    let session: VaultSession
    let vault: ReceivedVault
    /// It is to replace the vault here.
    var replacing: AppModel?
    @State private var keeping = false
    @State private var asking = false

    var body: some View {
        NavigationStack {
            FormScreen(
                title: vault.from.map { "The vault from \($0)" } ?? "A test vault",
                text: "Check that it’s yours before you set a master password for this iPhone."
            ) {
                Text(plain: contents)
                    .font(.headline)
                    .foregroundStyle(.fg)
                    .padding(20)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(.card, in: .rect(cornerRadius: Metric.corner))
                BusyButton(title: "Set a master password", busy: false) { keeping = true }
                TextButton(title: "This isn’t my vault") { asking = true }
            }
            .navigationDestination(isPresented: $keeping) { SetupScreen(session: session, replacing: replacing) }
            .toolbar {
                if let replacing {
                    ToolbarItem(placement: .cancellationAction) { Button("Cancel") { replacing.keep() } }
                }
            }
            .alert("Throw this vault away?", isPresented: $asking) {
                Button("Throw away", role: .destructive) {
                    if let replacing { replacing.keep() } else { Task { await session.discardReceived() } }
                }
                Button("Keep it", role: .cancel) {}
            } message: {
                Text(
                    replacing == nil
                        ? "Nothing of it stays on this iPhone. Add the iPhone again from your own computer."
                        : "Nothing of it stays on this iPhone. The vault you have here stays."
                )
            }
        }
    }

    private var contents: LocalizedStringResource {
        let logins: LocalizedStringResource = "\(Int(vault.logins)) logins"
        if vault.servers == 0 { return logins }
        let servers: LocalizedStringResource = "\(Int(vault.servers)) server passwords"
        return "\(logins) and \(servers)"
    }
}
