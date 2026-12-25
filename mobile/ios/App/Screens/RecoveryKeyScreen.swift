import SwiftUI
import UIKit

/// The recovery key of a vault made here, until the user says they saved it.
struct RecoveryKeyScreen: View {
    let session: VaultSession
    let key: String
    @State private var saved = false
    @State private var notices = Notices()

    var body: some View {
        FormScreen(title: "Save your recovery key", text: "Write it down and keep it away from this iPhone.") {
            VStack(alignment: .leading, spacing: 4) {
                SecretText(text: Self.lines(key), spoken: Self.spoken(key), font: .title3.monospaced())
                    .lineSpacing(6)
                TextButton(title: "Copy", icon: "doc.on.doc") {
                    Clipboard.copy(key, secret: true)
                    notices.show(.copiedSecret("Recovery key"))
                }
            }
            .padding(.horizontal, 16)
            .padding(.top, 16)
            .padding(.bottom, 4)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.card, in: .rect(cornerRadius: Metric.corner))
            Note(
                text: "If you forget the master password, only this key opens the vault. Nobody can reset it.",
                warns: true
            )
            Toggle("I’ve saved my recovery key", isOn: $saved)
                .foregroundStyle(.fg)
                .frame(minHeight: Metric.touch)
            BusyButton(title: "Continue", busy: false) { hide(saved: true) }
                .disabled(!saved)
            TextButton(title: "Later") { hide(saved: false) }
        }
        .notices(notices)
        // Writing it down takes longer than the screen stays on by itself.
        // The vault still locks (`VaultSession.lockIfIdle`).
        .onAppear { UIApplication.shared.isIdleTimerDisabled = true }
        .onDisappear { UIApplication.shared.isIdleTimerDisabled = false }
    }

    private func hide(saved: Bool) {
        Task { await session.hideRecoveryKey(saved: saved) }
    }

    /// The key with a place for a line to end after each dash, also before a
    /// digit.
    static func lines(_ key: String) -> String {
        key.replacing("-", with: "-\u{200B}")
    }

    /// One character after another, with a pause after each four.
    static func spoken(_ key: String) -> String {
        key.split(separator: "-").map { $0.map(String.init).joined(separator: " ") }.joined(separator: ", ")
    }
}

/// Over the list, while the recovery key isn't saved.
struct UnsavedKeyCard: View {
    let session: VaultSession
    @State private var problem: Problem?

    var body: some View {
        OfferCard(
            icon: "key.horizontal", title: "Your recovery key isn’t saved yet",
            text: "It’s the only way back in if you forget the master password.", problem: problem
        ) {
            TextButton(title: "Show key") {
                Task { problem = await session.showRecoveryKey() }
            }
            .fontWeight(.semibold)
        }
    }
}

/// Opens the vault with its recovery key, and sets a new master password.
struct RecoverScreen: View {
    let session: VaultSession
    /// Asks for the master password instead.
    let back: () -> Void
    @FocusState private var focus: MasterField?
    @State private var key = ""
    @State private var typed = NewMaster()

    var body: some View {
        FormScreen(
            title: "Use your recovery key",
            text: session.recoveryOnly
                ? "The master password is gone on this iPhone. Enter the recovery key or the KeePass file’s password, then set a new one."
                : "Enter it and set a new master password for this iPhone."
        ) {
            SecretField(
                label: "Recovery key", text: $key, field: .recoveryKey, focus: $focus, prompt: "XXXX-XXXX-XXXX-…",
                submitLabel: .next, wraps: true, shown: true
            )
            .onSubmit { focus = .master }
            NewMasterFields(
                label: "New master password", labelAgain: "Repeat new master password", typed: $typed, focus: $focus,
                submit: submit
            )
            if let problem = session.problem { ErrorText(problem: problem) }
            BusyButton(title: "Unlock and set password", busy: session.busy, action: submit)
            if !session.recoveryOnly {
                TextButton(title: "Use master password") {
                    session.clearProblem()
                    back()
                }
                .disabled(session.busy)
            }
        }
        .onChange(of: key) {
            session.clearProblem()
            // Return, or a line pasted whole: a key has no line breaks.
            guard key.contains(where: \.isNewline) else { return }
            key.removeAll(where: \.isNewline)
            focus = .master
        }
        .onChange(of: typed) { session.clearProblem() }
        .onChange(of: session.idles) { forget() }
    }

    private func submit() {
        Task { if await session.recover(key, typed.first, again: typed.again) { forget() } }
    }

    private func forget() {
        key = ""
        typed = NewMaster()
    }
}
