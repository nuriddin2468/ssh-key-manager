import SshkmCore
import SwiftUI

/// Another of the user's devices says that one is lost. Either may be the lost
/// one, whoever has it could say so too, so only the user can tell.
struct LossScreen: View {
    let question: LossQuestion
    let model: DevicesModel
    let session: VaultSession
    let place: Place
    let notices: Notices
    @State private var chosen: LossAnswer?
    @State private var busy = false
    @State private var problem: Problem?

    var body: some View {
        let (device, by) = (question.device, question.by)
        FormScreen(
            title: "Is \(device.name) lost?",
            text: "\(by.name) says so. If you don’t have \(by.name), that may be the lost one.", showsTile: false
        ) {
            FormCard {
                choice(.device, "\(device.name) is lost", device.origin)
                choice(.by, "\(by.name) is lost", by.origin)
                choice(.neither, "Neither is lost", String(localized: "You have both."))
            }
            switch chosen {
            case nil: EmptyView()
            case .neither:
                if let problem { ErrorText(problem: problem) }
                BusyButton(title: "Keep both", busy: busy) {
                    busy = true
                    Task {
                        problem = await answer(.neither, nil)
                        busy = false
                    }
                }
            case .device: lost(device, .device)
            case .by: lost(by, .by)
            }
        }
        .navigationBarTitleDisplayMode(.inline)
    }

    private func choice(_ answer: LossAnswer, _ title: LocalizedStringResource, _ note: String) -> some View {
        ChoiceRow(title: title, note: note, chosen: chosen == answer) { chosen = answer }.disabled(busy)
    }

    @ViewBuilder private func lost(_ device: DeviceKnown, _ answer: LossAnswer) -> some View {
        Note(
            text: "\(device.name) stops syncing with your devices; this can’t be undone. Its copy of the vault stays on it.",
            warns: true
        )
        ConfirmFields(session: session, reason: String(localized: "Mark \(device.name) as lost")) {
            await self.answer(answer, $0)
        }
        // Another device's starts anew.
        .id(answer)
    }

    /// Says what went wrong, if anything did.
    private func answer(_ answer: LossAnswer, _ yes: Authorization?) async -> Problem? {
        switch await model.answer(question, answer, yes) {
        case .failed(let problem): return problem
        case .closed:
            leave()
            notices.show(.lossClosed)
        case .done:
            leave()
            switch answer {
            case .neither: break
            // Where the user marked it, they saw what is left to do.
            case .device: notices.show(.lost(question.device.name))
            case .by: place.path.append(.afterLoss(question.by.name))
            }
        }
        return nil
    }

    private func leave() { place.path.removeAll { $0 == .loss(question) } }
}

/// What the user has to do themself once a device is marked lost: it still has
/// a copy of the vault, and its keys.
struct AfterLossScreen: View {
    let name: String
    let place: Place

    var body: some View {
        FormScreen(title: "\(name) is marked lost", text: "It had your vault, so there’s more to do.") {
            NumberedSteps(steps: [
                "Change the passwords that were in the vault, the important ones first.",
                "Sign it out of your accounts too.",
                "On a computer, take its keys off your servers.",
                "Create a new recovery key there: the old one still opens the vault.",
            ])
            BusyButton(title: "Done", busy: false) { place.path.removeAll { $0 == .afterLoss(name) } }
        }
        .navigationBarTitleDisplayMode(.inline)
    }
}

extension DeviceKnown {
    /// How this iPhone knows it: what tells it from one that only took its name.
    var origin: String {
        let kind = phone ? String(localized: "Phone") : String(localized: "Computer")
        // Without a day it was removed before this iPhone had the vault.
        let origin = SyncTime.day(since).map { came(kind, on: $0) } ?? kind
        return firstName.map { String(localized: "\(origin) as “\($0)”") } ?? origin
    }

    private func came(_ kind: String, on day: String) -> String {
        if let from { return String(localized: "\(kind) · added through \(from) on \(day)") }
        return addedHere
            ? String(localized: "\(kind) · added here on \(day)")
            : String(localized: "\(kind) · added to the vault on \(day)")
    }
}
