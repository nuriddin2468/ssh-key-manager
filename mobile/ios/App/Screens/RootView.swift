import SwiftUI

struct RootView: View {
    let app: AppModel

    var body: some View {
        Group {
            if let next = app.next {
                ReplacingScreen(app: app, next: next)
            } else {
                VaultScreen(app: app, session: app.home.session)
            }
        }
        .alert(
            "The vault wasn’t replaced", isPresented: .constant(app.problem != nil), presenting: app.problem
        ) { _ in
            Button("OK", role: .cancel) { app.clearProblem() }
        } message: {
            Text($0.message)
        }
    }
}

/// The screen for where the vault stands.
private struct VaultScreen: View {
    let app: AppModel
    let session: VaultSession

    var body: some View {
        switch session.state {
        case .loading:
            Color.canvas.ignoresSafeArea()
        case .missing:
            MissingScreen(session: session, pairing: app.home.pairing)
        case .received(let vault):
            ReceivedScreen(session: session, vault: vault)
        case .locked:
            UnlockScreen(session: session)
        case .unlocked(let contents):
            if let key = session.recoveryKey {
                RecoveryKeyScreen(session: session, key: key)
            } else {
                LoginsScreen(app: app, session: session, contents: contents, place: app.home.place, notices: app.home.notices)
            }
        case .failed(let problem):
            FailedScreen(session: session, problem: problem)
        }
    }
}

/// No vault yet: it comes from a computer, or is made here. A debug build has
/// a made-up one too.
struct MissingScreen: View {
    let session: VaultSession
    let pairing: PairingModel
    @State private var adding = false
    @State private var creating = false

    var body: some View {
        NavigationStack {
            FormScreen(
                title: "No vault on this iPhone",
                text: "If your computer has a vault, get it from there: two vaults can’t be merged."
            ) {
                BusyButton(title: "Get it from my computer", busy: false) { adding = true }
                SecondaryButton(title: "Create a vault here", icon: "plus") { creating = true }
                #if DEBUG
                    if let problem = session.problem { ErrorText(problem: problem) }
                    SecondaryButton(title: "Load a test vault", icon: "testtube.2") {
                        Task { await session.receiveTestVault() }
                    }
                #endif
            }
            .navigationDestination(isPresented: $adding) { PairingScreen(pairing: pairing) }
            .navigationDestination(isPresented: $creating) { SetupScreen(session: session, creates: true) }
        }
    }
}

/// This iPhone's master password, for the vault that came or for a new one.
struct SetupScreen: View {
    let session: VaultSession
    var creates = false
    /// The vault that came is to replace the one here.
    var replacing: AppModel?
    @FocusState private var focus: MasterField?
    @State private var typed = NewMaster()

    var body: some View {
        FormScreen(
            title: "Set a master password for this iPhone",
            text: creates
                ? "If you lose both it and the recovery key you get next, nobody can open the vault."
                : "It opens the vault on this iPhone and can differ from your computers’."
        ) {
            NewMasterFields(typed: $typed, focus: $focus, submit: submit)
            if replacing != nil {
                Note(text: "This deletes the vault this iPhone has now. It can’t be undone.", warns: true)
            }
            if let problem = session.problem { ErrorText(problem: problem) }
            BusyButton(title: button, busy: session.busy || replacing?.busy == true, action: submit)
        }
        .navigationBarBackButtonHidden(replacing?.busy == true)
        .onChange(of: typed) { session.clearProblem() }
        .onChange(of: session.idles) { typed = NewMaster() }
        .onDisappear { session.clearProblem() }
    }

    private var button: LocalizedStringResource {
        creates ? "Create vault" : replacing == nil ? "Set password and open" : "Replace the vault"
    }

    private func submit() {
        Task {
            let done =
                if let replacing {
                    await replacing.finish(typed.first, again: typed.again)
                } else if creates {
                    await session.create(typed.first, again: typed.again)
                } else {
                    await session.setMasterPassword(typed.first, again: typed.again)
                }
            if done { typed = NewMaster() }
        }
    }
}

/// The locked vault: opened with the master password, Face ID, or the
/// recovery key.
struct UnlockScreen: View {
    let session: VaultSession
    @State private var recovering = false

    var body: some View {
        if recovering || session.recoveryOnly {
            RecoverScreen(session: session) { recovering = false }
        } else {
            MasterScreen(session: session) { recovering = true }
        }
    }
}

private struct MasterScreen: View {
    private enum Field { case master }

    let session: VaultSession
    /// Asks for the recovery key instead.
    let recover: () -> Void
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
            TextButton(title: "Forgot it? Use the recovery key") {
                session.clearProblem()
                recover()
            }
            .disabled(session.busy)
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
