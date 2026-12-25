import SwiftUI
import UIKit

/// What opens and locks the vault.
struct SettingsScreen: View {
    let session: VaultSession
    @AppStorage(LockAfter.key) private var lockAfter = LockAfter.standard
    @Environment(\.scenePhase) private var phase
    /// Where the switch is going, until it is there.
    @State private var turning: Bool?
    @State private var problem: Problem?

    var body: some View {
        List {
            if let biometry = session.device.biometry { unlocking(with: biometry) }
            Section {
                Picker("Lock after", selection: $lockAfter) {
                    ForEach(LockAfter.allCases, id: \.self) { Text($0.label) }
                }
                .foregroundStyle(.fg)
                .listRowBackground(Color.card)
            } footer: {
                Text("Counted from your last touch. Leaving the app locks it at once.").foregroundStyle(.muted)
            }
        }
        .listSectionSpacing(20)
        .scrollContentBackground(.hidden)
        .background(.canvas)
        .navigationTitle("Settings")
        .navigationBarTitleDisplayMode(.inline)
        // The user may be back from the iPhone's Settings.
        .onChange(of: phase, initial: true) { if phase == .active { session.device.update() } }
    }

    @ViewBuilder private func unlocking(with biometry: Biometry) -> some View {
        let name = biometry.kind.name
        Section {
            Toggle("Unlock with \(name)", isOn: isOn)
                .foregroundStyle(.fg)
                .disabled(turning != nil || biometry.state != .ready && !session.device.isOn)
                .listRowBackground(Color.card)
            if let problem { ErrorText(problem: problem).listRowBackground(Color.card) }
            if biometry.state == .denied, let settings = URL(string: UIApplication.openSettingsURLString) {
                Link("Open Settings", destination: settings).listRowBackground(Color.card)
            }
        } footer: {
            Group {
                switch biometry.state {
                case .ready: Text("You still enter the master password after a restart, and once a week.")
                case .notSetUp: Text("Set up \(name) in the iPhone’s Settings first.")
                case .denied: Text("Allow \(name) for this app in the iPhone’s Settings.")
                }
            }
            .foregroundStyle(.muted)
        }
    }

    private var isOn: Binding<Bool> {
        Binding {
            turning ?? session.device.isOn
        } set: { on in
            turning = on
            problem = nil
            Task {
                problem = await session.setDeviceUnlock(on)
                turning = nil
            }
        }
    }
}

/// Offers Face ID or Touch ID, over the list.
struct DeviceUnlockOffer: View {
    let session: VaultSession
    let notices: Notices
    let kind: Biometry.Kind
    @Environment(\.dynamicTypeSize) private var size
    @State private var busy = false
    @State private var problem: Problem?

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                // The largest text needs the room.
                if !size.isAccessibilitySize {
                    Image(systemName: kind.icon).foregroundStyle(.accent1).accessibilityHidden(true)
                }
                Text("Unlock with \(kind.name)?").foregroundStyle(.fg).accessibilityAddTraits(.isHeader)
            }
            .font(.headline)
            Text("Open the vault without typing the master password.")
                .font(.subheadline)
                .foregroundStyle(.muted)
            if let problem { ErrorText(problem: problem).padding(.top, 4) }
            // Under each other where they have no room side by side.
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 24) { buttons }
                VStack(alignment: .leading, spacing: 0) { buttons }
            }
            .disabled(busy)
        }
        .padding(.top, 6)
        .listRowBackground(Color.card)
    }

    @ViewBuilder private var buttons: some View {
        TextButton(title: "Turn on", action: turnOn).fontWeight(.semibold)
        TextButton(title: "Not now") { session.device.decline() }
    }

    private func turnOn() {
        busy = true
        Task {
            problem = await session.setDeviceUnlock(true)
            busy = false
            if session.device.isOn { notices.show(.faceOn(kind.name)) }
        }
    }
}
