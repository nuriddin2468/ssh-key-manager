import SwiftUI

/// The screen for where the vault stands.
struct RootView: View {
    let session: VaultSession
    /// Kept here, it stays through a lock.
    @State private var place = Place()

    var body: some View {
        switch session.state {
        case .loading:
            Color.canvas.ignoresSafeArea()
        case .missing:
            MissingScreen(session: session)
        case .received:
            SetupScreen(session: session)
        case .locked:
            UnlockScreen(session: session)
        case .unlocked(let contents):
            LoginsScreen(session: session, contents: contents, place: place)
        case .failed(let problem):
            FailedScreen(session: session, problem: problem)
        }
    }
}

/// No vault yet. Adding the iPhone to the user's devices comes with pairing
/// (docs/ios.md); a debug build has a made-up vault meanwhile.
struct MissingScreen: View {
    let session: VaultSession

    var body: some View {
        FormScreen(title: "No vault on this iPhone", text: "It will come from one of your computers.") {
            #if DEBUG
                if let problem = session.problem { ErrorText(problem: problem) }
                BusyButton(title: "Load a test vault", busy: session.busy) {
                    Task { await session.receiveTestVault() }
                }
            #endif
        }
    }
}

/// This iPhone's master password, for the vault that came.
struct SetupScreen: View {
    private enum Field { case master, again }

    let session: VaultSession
    @FocusState private var focus: Field?
    @State private var master = ""
    @State private var again = ""

    var body: some View {
        FormScreen(
            title: "Set a master password for this iPhone",
            text: "It opens the vault on this iPhone and can differ from your computers’."
        ) {
            VStack(alignment: .leading, spacing: 10) {
                SecretField(label: "Master password", text: $master, field: .master, focus: $focus, submitLabel: .next)
                    .onSubmit { focus = .again }
                if !master.isEmpty { StrengthMeter(score: Strength.of(master)) }
            }
            SecretField(label: "Repeat master password", text: $again, field: .again, focus: $focus)
                .onSubmit(submit)
            if let problem = session.problem { ErrorText(problem: problem) }
            BusyButton(title: "Set password and open", busy: session.busy, action: submit)
        }
        .onChange(of: master) { session.clearProblem() }
        .onChange(of: again) { session.clearProblem() }
        .onChange(of: session.idles) {
            master = ""
            again = ""
        }
    }

    private func submit() {
        Task {
            if await session.setMasterPassword(master, again: again) {
                master = ""
                again = ""
            }
        }
    }
}

struct UnlockScreen: View {
    private enum Field { case master }

    let session: VaultSession
    @Environment(\.scenePhase) private var phase
    @FocusState private var focus: Field?
    @State private var master = ""

    var body: some View {
        FormScreen(title: "The vault is locked", text: "Enter your master password to open it.") {
            if let note { Note(text: note) }
            SecretField(label: "Master password", text: $master, field: .master, focus: $focus)
                .onSubmit(submit)
            if let problem = session.problem { ErrorText(problem: problem) }
            BusyButton(title: "Unlock", busy: session.busy, action: submit)
            if session.device.status == .ready, let kind = session.device.biometry?.kind {
                SecondaryButton(title: "Unlock with \(kind.name)", icon: kind.icon) {
                    focus = nil
                    Task { typeInstead(await session.unlockWithDevice()) }
                }
                .disabled(session.busy)
            }
        }
        .onChange(of: master) { if !master.isEmpty { session.clearProblem() } }
        .onChange(of: session.idles) { master = "" }
        .onChange(of: phase, initial: true) {
            if phase == .active { Task { typeInstead(await session.unlockOnReturn()) } }
        }
    }

    /// After a face that didn't open the vault, or "Use master password".
    private func typeInstead(_ outcome: VaultSession.Outcome) {
        if outcome == .refused { focus = .master }
    }

    /// Why Face ID can't open the vault now.
    private var note: LocalizedStringResource? {
        guard let name = session.device.biometry?.kind.name else { return nil }
        switch session.device.status {
        case .off, .ready:
            return nil
        case .afterRestart:
            return "After a restart, \(name) needs your master password once."
        case .weekly:
            return "Once a week, \(name) needs your master password."
        case .changed:
            return "\(name) changed on this iPhone, so it no longer opens the vault."
        case .gone:
            return "\(name) no longer opens this vault."
        }
    }

    private func submit() {
        Task {
            // A wrong one goes too: it is typed again from the start.
            let opened = await session.unlock(master)
            master = ""
            if !opened { focus = .master }
        }
    }
}

/// The vault's files can't be read.
struct FailedScreen: View {
    let session: VaultSession
    let problem: Problem

    var body: some View {
        FormScreen(title: "The vault can’t be opened", text: problem.message) {
            BusyButton(title: "Try again", busy: session.busy) {
                Task { await session.refresh() }
            }
        }
    }
}
