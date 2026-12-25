import SshkmCore
import SwiftUI
import UIKit

/// Getting the vault from a computer, one step after another.
struct PairingScreen: View {
    let pairing: PairingModel
    /// The vault is to replace the one here.
    var replacing: AppModel?

    var body: some View {
        Group {
            switch pairing.state {
            case .steps: StepsScreen(pairing: pairing)
            case .scanning(let wrong): ScannerScreen(pairing: pairing, wrong: wrong)
            case .talking(let talk): TalkScreen(pairing: pairing, talk: talk)
            case .added(let computer): AddedScreen(computer: computer)
            case .failed(let problem): NotAddedScreen(pairing: pairing, problem: problem, isReplacing: replacing != nil)
            }
        }
        .navigationBarBackButtonHidden(isTalking)
        .toolbar {
            if isTalking {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { pairing.cancel() } }
            } else if let replacing {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { replacing.keep() } }
            }
        }
        .onChange(of: staysOn, initial: true) { UIApplication.shared.isIdleTimerDisabled = staysOn }
        .onDisappear {
            UIApplication.shared.isIdleTimerDisabled = false
            pairing.cancel()
        }
    }

    private var isTalking: Bool {
        if case .talking = pairing.state { true } else { false }
    }

    /// The iPhone mustn't lock itself while the user is at the computer.
    private var staysOn: Bool {
        if case .scanning = pairing.state { true } else { isTalking }
    }
}

/// What to do on the computer first.
private struct StepsScreen: View {
    let pairing: PairingModel

    var body: some View {
        FormScreen(title: "Add this iPhone to your devices", text: "On your computer:") {
            NumberedSteps(steps: [
                "Open SSH Key Manager and unlock the vault.",
                "In Nearby, under My devices, choose “Add a phone”.",
                "Scan the code it shows. The iPhone needs to be on the same Wi‑Fi.",
            ])
            BusyButton(title: "Scan the code", busy: false) { pairing.scan() }
        }
    }
}

/// The camera, and what it should see.
private struct ScannerScreen: View {
    let pairing: PairingModel
    let wrong: Problem?
    @State private var access: CodeCamera.Access?
    @State private var camera: CodeCamera?

    var body: some View {
        Group {
            switch access {
            case .denied:
                FormScreen(title: Self.title, text: "To scan the code, allow the camera in Settings.") { OpenSettings() }
            case .missing:
                FormScreen(title: Self.title, text: "This iPhone has no camera to scan the code with.") { EmptyView() }
            case .ready, nil:
                scanner
            }
        }
        .task {
            #if DEBUG
                if let text = UserDefaults.standard.string(forKey: "test-code") {
                    access = .ready
                    return pairing.found(text)
                }
            #endif
            access = await CodeCamera.access()
            guard access == .ready else { return }
            let camera = CodeCamera { pairing.found($0) }
            self.camera = camera
            camera.start()
        }
        .onDisappear { camera?.stop() }
    }

    private static let title: LocalizedStringResource = "Scan the code on your computer"

    private var scanner: some View {
        VStack(spacing: 0) {
            ZStack {
                Color.black
                if let camera { CameraPicture(session: camera.session) }
            }
            .frame(minHeight: 200, maxHeight: .infinity)
            .accessibilityElement()
            .accessibilityLabel("Camera, looking for the code")
            ScrollView {
                VStack(alignment: .leading, spacing: 8) {
                    Text(Self.title)
                        .font(.title2.bold())
                        .foregroundStyle(.fg)
                        .accessibilityAddTraits(.isHeader)
                    if let wrong {
                        ErrorText(problem: wrong)
                    } else {
                        Text("Point the camera at the QR code in “Add a phone”.").foregroundStyle(.muted)
                    }
                }
                .frame(maxWidth: Metric.content, alignment: .leading)
                .padding(20)
                .frame(maxWidth: .infinity)
            }
            .scrollBounceBehavior(.basedOnSize)
            .fixedSize(horizontal: false, vertical: true)
        }
        .background(.canvas)
    }
}

/// The conversation with the computer.
private struct TalkScreen: View {
    let pairing: PairingModel
    let talk: PairingModel.Talk

    private var computer: String { talk.computer ?? String(localized: "Your computer") }

    var body: some View {
        FormScreen(title: title, text: text) {
            switch talk.step {
            case .compare(let code) where !talk.answered:
                CodeCard(code: code)
                BusyButton(title: "Codes match", busy: false) { pairing.compared(true) }
                SecondaryButton(title: "Codes differ", icon: "xmark") { pairing.compared(false) }
            case .compare(let code), .waiting(let code):
                CodeCard(code: code)
                ProgressView()
            case .transfer(let done, let total):
                ProgressView(value: Double(done), total: Double(max(total, 1)))
            case .connecting, .approving, .authorize:
                ProgressView()
            }
        }
        .onChange(of: heading) { AccessibilityNotification.ScreenChanged().post() }
    }

    /// Another one means another step.
    private var heading: String { String(localized: title) + String(localized: text) }

    private var title: LocalizedStringResource {
        switch talk.step {
        case .connecting: "Connecting to your computer…"
        case .compare, .waiting: "Compare the codes"
        case .approving, .authorize: "Confirm on \(computer)"
        case .transfer: "Receiving the vault…"
        }
    }

    private var text: LocalizedStringResource {
        switch talk.step {
        case .connecting: "If iOS asks about your local network, allow it."
        case .compare where !talk.answered: "\(computer) shows a code. Is it the same as this one?"
        case .compare, .waiting: "Waiting for \(computer) to compare the code…"
        case .approving, .authorize: "With Touch ID, Windows Hello or the master password."
        case .transfer: "Keep the app open."
        }
    }
}

/// Six digits to compare with another screen's.
private struct CodeCard: View {
    let code: String

    var body: some View {
        Text(verbatim: "\(code.prefix(3)) \(code.dropFirst(3))")
            .font(.system(.largeTitle, design: .monospaced).bold())
            .foregroundStyle(.fg)
            .lineLimit(1)
            .minimumScaleFactor(0.4)
            .speechSpellsOutCharacters()
            .padding(20)
            .frame(maxWidth: .infinity)
            .background(.card, in: .rect(cornerRadius: Metric.corner))
    }
}

/// This iPhone is one of the user's devices again.
private struct AddedScreen: View {
    let computer: String
    // The core has an `Environment` too.
    @SwiftUI.Environment(\.dismiss) private var dismiss

    var body: some View {
        FormScreen(
            title: "This iPhone was added", text: "It’s one of your devices with \(computer) now, and can sync."
        ) {
            BusyButton(title: "Done", busy: false) { dismiss() }
        }
    }
}

/// The vault didn't come, and what helps.
private struct NotAddedScreen: View {
    let pairing: PairingModel
    let problem: Problem
    let isReplacing: Bool

    var body: some View {
        FormScreen(title: "The iPhone wasn’t added", text: problem.message) {
            switch problem {
            case .pairing(.notReached):
                NumberedSteps(steps: [
                    "Allow the local network for this app in Settings.",
                    "Connect both to the same Wi‑Fi.",
                    "If that Wi‑Fi keeps devices apart, connect the computer to this iPhone’s hotspot.",
                ])
            case .pairing(.codeClosed):
                Note(
                    text: "If you didn’t use it, someone else may have. On your computer, confirm only a code this iPhone shows.",
                    warns: true
                )
            default:
                EmptyView()
            }
            if isReplacing { Note(text: "The vault on this iPhone hasn’t changed.") }
            BusyButton(title: "Scan a new code", busy: false) { pairing.scan() }
            if problem == .pairing(.notReached) { OpenSettings() }
        }
    }
}

/// The app's page in the iPhone's Settings.
struct OpenSettings: View {
    var body: some View {
        SecondaryButton(title: "Open Settings", icon: "gear") {
            guard let settings = URL(string: UIApplication.openSettingsURLString) else { return }
            UIApplication.shared.open(settings)
        }
    }
}
