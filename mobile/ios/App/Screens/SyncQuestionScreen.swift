import SshkmCore
import SwiftUI

/// What a sync asks the user, in place of the devices it goes on between.
/// Whoever leaves it without an answer has decided nothing.
struct SyncQuestionScreen: View {
    let model: DevicesModel
    let question: SyncQuestion

    var body: some View {
        Group {
            switch question.what {
            case .review(let review): ReviewForm(model: model, peer: question.peer, review: review)
            case .hosts(let hosts):
                AllowForm(
                    model: model, title: "Allow these servers from \(question.peer)?",
                    text: "When connecting, they run a program or open access. Your other devices may get them too.",
                    items: hosts.map { ($0.host, $0.lines) }
                )
            case .variables(let environments):
                AllowForm(
                    model: model, title: "Allow these variables from \(question.peer)?",
                    text: "They make programs load code when set in a shell or a .env file.",
                    items: environments.map { ($0.environment, $0.variables.map { "\($0.name)=\($0.value)" }) }
                )
            }
        }
        .navigationBarBackButtonHidden()
        .toolbar {
            ToolbarItem(placement: .cancellationAction) { Button("Cancel") { model.cancel() } }
        }
        .onAppear { AccessibilityNotification.ScreenChanged().post() }
    }
}

/// What both changed, what is risky and what the other device deleted, each
/// with its choice. None is made for the user.
private struct ReviewForm: View {
    let model: DevicesModel
    let peer: String
    let review: SyncReview
    @State private var choices = ReviewChoices()
    @State private var showsAll = false

    /// Of a long list of what was deleted.
    private static let first = 10

    var body: some View {
        FormScreen(
            title: "Changes from \(peer)", text: "What you leave unchosen waits for the next sync.", showsTile: false
        ) {
            if !review.hostConflicts.isEmpty || !review.vaultConflicts.isEmpty { conflicts }
            if !review.riskyHosts.isEmpty || !review.riskyVault.isEmpty { risky }
            if !review.deletions.isEmpty { deletions }
            BusyButton(title: "Continue", busy: false) { model.reply(.choices(choices.made)) }
        }
    }

    private var conflicts: some View {
        FormCard(
            title: "Changed on both",
            note: review.vaultConflicts.isEmpty
                ? nil : "The version you don’t keep stays among the entry’s earlier versions."
        ) {
            ForEach(review.hostConflicts, id: \.host) { conflict in
                if conflict != review.hostConflicts.first { Divider() }
                ReviewItem(title: conflict.host, text: conflict.story(peer)) {
                    VersionChoice(peer: peer, chosen: $choices.hosts[conflict.host])
                }
            }
            ForEach(review.vaultConflicts, id: \.id) { conflict in
                if conflict != review.vaultConflicts.first || !review.hostConflicts.isEmpty { Divider() }
                ReviewItem(title: conflict.label, text: conflict.story(peer), differing: conflict.differing) {
                    ForEach(conflict.fields.filter(\.mayShow), id: \.id) { field in
                        FieldValues(name: field.name(in: conflict.kind), peer: peer) { theirs in
                            await model.value(conflict.id, field.id, theirs: theirs)
                        }
                    }
                    VersionChoice(peer: peer, chosen: $choices.vault[conflict.id])
                }
            }
        }
    }

    private var risky: some View {
        FormCard(
            title: "Runs a program or opens access", note: "What you don’t add isn’t asked about again until it changes."
        ) {
            ForEach(review.riskyHosts, id: \.host) { host in
                if host != review.riskyHosts.first { Divider() }
                ReviewItem(title: host.host, code: host.lines) { AddChoice(adds: $choices.riskyHosts[host.host]) }
            }
            ForEach(review.riskyVault, id: \.id) { item in
                if item != review.riskyVault.first || !review.riskyHosts.isEmpty { Divider() }
                let names = item.risky.formatted(.list(type: .and, width: .narrow))
                ReviewItem(title: item.label, text: "Make programs load code: \(names)") {
                    AddChoice(adds: $choices.riskyVault[item.id])
                }
            }
        }
    }

    private var deletions: some View {
        let all = review.deletions
        let shown = showsAll ? all : Array(all.prefix(Self.first))
        return FormCard(title: "Deleted on \(peer): \(all.count)") {
            VStack(alignment: .leading, spacing: 6) {
                ForEach(shown.indices, id: \.self) { Text(verbatim: shown[$0]).foregroundStyle(.fg) }
            }
            if shown.count < all.count { TextButton(title: "Show all \(all.count)") { showsAll = true } }
            Divider()
            Toggle("Delete them here too", isOn: $choices.deletes).tint(.accent1).foregroundStyle(.fg)
        }
    }
}

/// Whether something risky may come. Without a yes it is asked about again at
/// the next sync.
private struct AllowForm: View {
    let model: DevicesModel
    let title: LocalizedStringResource
    let text: LocalizedStringResource
    let items: [(name: String, lines: [String])]

    var body: some View {
        FormScreen(title: title, text: text, showsTile: false) {
            FormCard {
                ForEach(items.indices, id: \.self) { index in
                    if index > 0 { Divider() }
                    ReviewItem(title: items[index].name, code: items[index].lines)
                }
            }
            BusyButton(title: "Allow", busy: false) { model.reply(.allowed) }
            SecondaryButton(title: "Not now", icon: "clock") { model.reply(.later) }
        }
    }
}

/// One change under review: what it is, how it came about, and its choice.
private struct ReviewItem<Choice: View>: View {
    let title: String
    var text: LocalizedStringResource?
    var differing = ""
    /// What to read as it is written.
    var code: [String] = []
    @ViewBuilder let choice: Choice

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: title).fontWeight(.semibold).foregroundStyle(.fg)
                if let text { Text(plain: text).font(.subheadline).foregroundStyle(.muted) }
                if !differing.isEmpty { Text(plain: "Differs: \(differing)").font(.subheadline).foregroundStyle(.muted) }
                ForEach(code.indices, id: \.self) {
                    Text(verbatim: code[$0]).font(.subheadline.monospaced()).asWritten().foregroundStyle(.fg)
                }
            }
            .accessibilityElement(children: .combine)
            choice
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        // VoiceOver says whose choice it is.
        .accessibilityElement(children: .contain)
        .accessibilityLabel(Text(verbatim: title))
    }
}

extension ReviewItem where Choice == EmptyView {
    init(title: String, code: [String]) {
        self.init(title: title, code: code) { EmptyView() }
    }
}

private struct VersionChoice: View {
    let peer: String
    @Binding var chosen: ReviewChoices.Version?

    var body: some View {
        ChoiceRow(title: "Keep this iPhone’s", chosen: chosen == .mine) { chosen = chosen == .mine ? nil : .mine }
        ChoiceRow(title: "Take \(peer)’s", chosen: chosen == .theirs) { chosen = chosen == .theirs ? nil : .theirs }
    }
}

private struct AddChoice: View {
    @Binding var adds: Bool?

    var body: some View {
        ChoiceRow(title: "Add", chosen: adds == true) { adds = adds == true ? nil : true }
        ChoiceRow(title: "Don’t add", chosen: adds == false) { adds = adds == false ? nil : false }
    }
}

/// A field both changed: its two values once the user asks to see them.
private struct FieldValues: View {
    let name: String
    let peer: String
    /// Reads it here, or on the other device; `nil` if it can't be shown.
    let read: (_ theirs: Bool) async -> String?
    @State private var values: (mine: String?, theirs: String?)?

    var body: some View {
        if let values {
            TextButton(title: "Hide \(name)", icon: "eye.slash") { self.values = nil }
            VStack(alignment: .leading, spacing: 8) {
                value(String(localized: "This iPhone"), values.mine)
                value(peer, values.theirs)
            }
            .padding(.bottom, 4)
        } else {
            TextButton(title: "Show \(name)", icon: "eye") {
                Task { values = (await read(false), await read(true)) }
            }
        }
    }

    private func value(_ owner: String, _ value: String?) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(verbatim: owner).font(.footnote).foregroundStyle(.muted)
            // One that can't be shown says so: an empty one would look like a
            // value.
            switch value {
            case nil: Text("Can’t be shown").foregroundStyle(.muted)
            case "": Text("Empty").foregroundStyle(.muted)
            case let text?: SecretText(text: text).foregroundStyle(.fg)
            }
        }
        .accessibilityElement(children: .combine)
    }
}
