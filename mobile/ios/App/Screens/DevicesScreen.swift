import SshkmCore
import SwiftUI
import UIKit

/// The user's devices, and syncing with them. While it is on the screen they
/// can reach this iPhone too.
struct DevicesScreen: View {
    let model: DevicesModel
    let place: Place
    let notices: Notices
    // The core has an `Environment` too.
    @SwiftUI.Environment(\.scenePhase) private var phase
    @State private var isRenaming = false
    @State private var name = ""
    @State private var removing: MyDevice?
    @State private var problem: Problem?

    var body: some View {
        ZStack {
            if case .asking(let question) = model.sync {
                SyncQuestionScreen(model: model, question: question).id(ObjectIdentifier(question))
            } else {
                list
            }
        }
        .navigationTitle("My devices")
        .navigationBarTitleDisplayMode(.inline)
        .task { await model.stay() }
        // The iPhone would lock itself, and the vault with it.
        .onChange(of: model.sync.isRunning, initial: true) {
            UIApplication.shared.isIdleTimerDisabled = model.sync.isRunning
        }
        .onDisappear { UIApplication.shared.isIdleTimerDisabled = false }
        .alert("Name of this iPhone", isPresented: $isRenaming) {
            TextField("Name", text: $name)
            Button("Save") { Task { await model.rename(name) } }
            Button("Cancel", role: .cancel) {}
        }
    }

    private var list: some View {
        List {
            if !model.isAdded {
                Section {
                    OfferCard(
                        icon: "iphone.slash", title: "This iPhone isn’t one of your devices",
                        text: "It was removed, or has a new device key. Add it again from one of your computers."
                    ) {
                        TextButton(title: "Add this iPhone again") { place.path.append(.addAgain) }.fontWeight(.semibold)
                    }
                }
            }
            ForEach(model.questions, id: \.self) { question in
                Section {
                    OfferCard(
                        icon: "questionmark.circle", title: "\(question.by.name) says \(question.device.name) is lost",
                        text: "Syncing with both is paused until you answer."
                    ) {
                        TextButton(title: "Answer") { place.path.append(.loss(question)) }.fontWeight(.semibold)
                    }
                }
            }
            if model.sync != .idle { Section { SyncCard(model: model) } }
            if let problem = problem ?? model.problem {
                Section { ErrorText(problem: problem).listRowBackground(Color.card) }
            }
            if model.isAdded, hasOthers { automatic }
            if model.loaded { devices }
            if model.isAdded, hasOthers { hint }
        }
        .listSectionSpacing(20)
        .scrollContentBackground(.hidden)
        .background(.canvas)
        .onChange(of: model.questions) { AccessibilityNotification.LayoutChanged().post() }
    }

    private var hasOthers: Bool { model.devices.contains { !$0.this } }

    private var automatic: some View {
        Section {
            Toggle(
                "Sync automatically", isOn: Binding { model.auto.isOn } set: { model.turnAuto($0) }
            )
            .foregroundStyle(.fg)
            .listRowBackground(Color.card)
        } footer: {
            Text(
                "While the app is open and unlocked, with devices on this network that have it on too. What needs your choice waits."
            )
            .foregroundStyle(.muted)
        }
    }

    private var devices: some View {
        Section {
            ForEach(model.devices, id: \.key) { device in
                DeviceRow(
                    device: device, isHere: model.found[device.key] != nil, isAway: isAway(device),
                    canSync: !model.sync.isRunning && !model.isAsked(about: device), sync: { model.sync(with: device.key) }
                ) {
                    if device.this {
                        Button("Rename") {
                            name = device.name
                            isRenaming = true
                        }
                        // A computer that removed this iPhone only hangs up.
                        Button("Add this iPhone again") { place.path.append(.addAgain) }
                    } else {
                        if device.throughLost { Button("It’s mine") { Task { await model.isMine(device) } } }
                        Button("Remove from my devices", role: .destructive) { removing = device }
                    }
                }
                .confirmationDialog(
                    Text(plain: "Remove \(device.name) from your devices?"), isPresented: isRemoving(device), titleVisibility: .visible
                ) {
                    Button("Remove from my devices", role: .destructive) { remove(device) }
                    Button("Cancel", role: .cancel) {}
                } message: {
                    Text("It stops syncing. Its copy of the vault and its keys on servers stay.")
                }
            }
        } footer: {
            if model.isAdded, !hasOthers {
                Text("Only this iPhone so far, so there’s nothing to sync with.").foregroundStyle(.muted)
            } else if model.isReachable {
                Text("Your devices can reach this iPhone while this screen is open.").foregroundStyle(.muted)
            }
        }
    }

    /// What to do so that the user's devices are found.
    @ViewBuilder private var hint: some View {
        switch model.sight {
        case .found: EmptyView()
        case .looking:
            Section {
                HStack(spacing: 12) {
                    ProgressView()
                    Text("Looking for your devices…").foregroundStyle(.muted)
                }
                .accessibilityElement(children: .combine)
                .listRowBackground(Color.card)
            }
        case .denied:
            // iOS refuses until the user has answered its question, which is
            // over the app then.
            if phase == .active {
                Section {
                    Note(text: "To find your devices, allow the local network for this app in Settings.", warns: true)
                    OpenSettings()
                }
                .bare()
            }
        case .offline:
            Section {
                Note(text: "No Wi‑Fi. Join your computer’s, or connect the computer to this iPhone’s hotspot.", warns: true)
            }
            .bare()
        case .nothing:
            Section {
                NumberedSteps(steps: [
                    "Open SSH Key Manager on your computer and unlock its vault.",
                    "On a Mac, allow it in System Settings → Privacy & Security → Local Network.",
                    "If that Wi‑Fi keeps devices apart, connect the computer to this iPhone’s hotspot.",
                ])
            } header: {
                Text("None of your devices is found yet")
                    .font(.headline)
                    .foregroundStyle(.fg)
                    .textCase(nil)
            }
            .bare()
        }
    }

    private func isAway(_ device: MyDevice) -> Bool {
        model.found[device.key] == nil && (model.sight == .found || model.sight == .nothing)
    }

    private func isRemoving(_ device: MyDevice) -> Binding<Bool> {
        Binding {
            removing == device
        } set: { removes in
            if !removes, removing == device { removing = nil }
        }
    }

    private func remove(_ device: MyDevice) {
        Task {
            problem = await model.remove(device)
            if problem == nil { notices.show(.removed(device.name)) }
        }
    }
}

extension View {
    /// Rows that have a card of their own.
    fileprivate func bare() -> some View {
        listRowInsets(EdgeInsets())
            .listRowBackground(Color.clear)
            .listRowSeparator(.hidden)
    }
}

/// One of the user's devices: its name, how it stands, and what to do with it.
private struct DeviceRow<Actions: View>: View {
    let device: MyDevice
    let isHere: Bool
    /// It was looked for, and isn't on this network.
    let isAway: Bool
    let canSync: Bool
    let sync: () -> Void
    @ViewBuilder let actions: Actions
    @SwiftUI.Environment(\.dynamicTypeSize) private var size

    var body: some View {
        let large = size.isAccessibilitySize
        // Of the icon and the space after it.
        let indent: CGFloat = large ? 0 : 40
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 0) {
                // The largest text needs the room.
                if !large {
                    Image(systemName: device.phone ? "iphone" : "laptopcomputer")
                        .foregroundStyle(.accent1)
                        .frame(width: 28)
                        .frame(width: indent, alignment: .leading)
                        .accessibilityHidden(true)
                }
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: device.name).foregroundStyle(.fg)
                    TimelineView(.everyMinute) { _ in status.font(.subheadline).foregroundStyle(.muted) }
                    if let waits { Text("\(waits) changes wait for you").font(.subheadline).foregroundStyle(.fg) }
                    ForEach(notes.indices, id: \.self) { Text(plain: notes[$0]).font(.subheadline).foregroundStyle(.warning) }
                    if let auto = device.auto {
                        Text(plain: auto.text).font(.subheadline).foregroundStyle(auto.isFailing ? .warning : .muted)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .accessibilityElement(children: .combine)
                Menu {
                    actions
                } label: {
                    Image(systemName: "ellipsis")
                        .foregroundStyle(.accent1)
                        .dynamicTypeSize(...DynamicTypeSize.accessibility1)
                        .frame(minWidth: Metric.touch, minHeight: Metric.touch)
                        .contentShape(.rect)
                }
                .accessibilityLabel(Text(plain: "More for \(device.name)"))
                // Its icon, not its edge, lines up with the row's.
                .padding(.trailing, -12)
            }
            // Under the text: beside it, the word is too long in Russian.
            if isHere {
                Button(action: sync) {
                    Text(waits == nil ? "Sync" : "Review")
                        .fontWeight(.semibold)
                        .multilineTextAlignment(.leading)
                        .frame(minHeight: Metric.touch)
                        .contentShape(.rect)
                }
                .buttonStyle(.borderless)
                .foregroundStyle(canSync ? .accent1 : .muted)
                .disabled(!canSync)
                .accessibilityLabel(Text(plain: waits == nil ? "Sync with \(device.name)" : "Review changes from \(device.name)"))
                .padding(.leading, indent)
            }
        }
        .padding(.top, 4)
        .padding(.bottom, isHere ? 0 : 4)
        .alignmentGuide(.listRowSeparatorLeading) { $0[.leading] + indent }
        .listRowBackground(Color.card)
    }

    private var status: Text {
        if device.this { return Text("This iPhone") }
        let synced =
            SyncTime.ago(device.lastSync).map { String(localized: "Synced \($0)") } ?? String(localized: "Not synced yet")
        return isAway ? Text("Not on this network · \(synced)") : Text(verbatim: synced)
    }

    private var waits: Int? {
        let all = device.waits.map { Int($0.changes) + Int($0.conflicts) } ?? 0
        return all > 0 ? all : nil
    }

    private var notes: [LocalizedStringResource] {
        var notes: [LocalizedStringResource] = []
        if device.throughLost {
            notes.append("Added through a device that’s now lost. If it isn’t yours, mark it lost on a computer.")
        }
        switch device.keyNote {
        case .behind:
            notes.append(
                isHere
                    ? "Doesn’t have the new sync key yet. Sync with it."
                    : "Doesn’t have the new sync key yet. Open the app on it."
            )
        case .old: notes.append("Update the app on it so it can get the new sync key.")
        case .recovery: notes.append("On the old recovery key: sync, then enter the master password there.")
        case nil: break
        }
        return notes
    }
}

/// How the sync goes, or went: what it changed on each side, and what is left
/// for the user.
private struct SyncCard: View {
    let model: DevicesModel

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            switch model.sync {
            case .idle, .asking: EmptyView()
            case .running(let peer):
                HStack(spacing: 12) {
                    ProgressView()
                    title(peer.map { "Syncing with \($0)…" } ?? "Syncing…")
                }
                TextButton(title: "Cancel") { model.cancel() }
            case .done(let peer, let report):
                if report.waits > 0 {
                    HStack(spacing: 12) {
                        warning
                        title("\(report.waits) changes wait for you")
                    }
                    Text("The rest is synced. Until you decide, each device keeps its own.")
                        .font(.subheadline)
                        .foregroundStyle(.fg)
                } else {
                    title(peer.map { "Synced with \($0)" } ?? "Synced")
                }
                SyncSummary(peer: peer, report: report)
                TextButton(title: "OK") { model.dismiss() }
            case .failed(let problem):
                title("The sync didn’t go through")
                ErrorText(problem: problem)
                TextButton(title: "OK") { model.dismiss() }
            }
        }
        // The row grows with it: large text was cut short.
        .fixedSize(horizontal: false, vertical: true)
        .padding(.top, 6)
        .listRowBackground(Color.card)
        .onChange(of: model.sync) { AccessibilityNotification.LayoutChanged().post() }
    }

    private var warning: some View {
        Image(systemName: "exclamationmark.triangle").foregroundStyle(.warning).accessibilityHidden(true)
    }

    private func title(_ text: LocalizedStringResource) -> some View {
        Text(plain: text).font(.headline).foregroundStyle(.fg).accessibilityAddTraits(.isHeader)
    }
}

/// What a sync did on both sides.
private struct SyncSummary: View {
    let peer: String?
    let report: SyncReport

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            side(String(localized: "This iPhone"), report.here)
            side(peer ?? String(localized: "The other device"), report.elsewhere)
            let notes = report.notes
            ForEach(notes.indices, id: \.self) { index in
                Label {
                    Text(plain: notes[index]).foregroundStyle(.fg)
                } icon: {
                    Image(systemName: "exclamationmark.triangle").foregroundStyle(.warning).accessibilityHidden(true)
                }
            }
        }
        .font(.subheadline)
    }

    private func side(_ name: String, _ lines: [LocalizedStringResource]) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(verbatim: name).foregroundStyle(.muted)
            ForEach(lines.indices, id: \.self) { Text(plain: lines[$0]).foregroundStyle(.fg) }
        }
        .accessibilityElement(children: .combine)
    }
}
