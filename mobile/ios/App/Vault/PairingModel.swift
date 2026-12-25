import Foundation
import Observation
import SshkmCore
import UIKit

/// Getting the vault from a computer: its QR code, the same digits on both
/// screens, and the computer's user confirming. What came waits in the core
/// for this iPhone's master password.
@MainActor
@Observable
final class PairingModel {
    enum State: Equatable {
        /// What to do on the computer first.
        case steps
        /// The camera looks for the code; what was wrong with the last one.
        case scanning(Problem?)
        case talking(Talk)
        /// This iPhone had the computer's vault, and is one of the user's
        /// devices again.
        case added(String)
        case failed(Problem)
    }

    struct Talk: Equatable {
        /// The computer's name, once it said it.
        var computer: String?
        var step: Step
        /// This user compared the codes.
        var answered = false
    }

    private(set) var state: State = .steps

    private let bridge: any PairingBridge
    /// A vault came.
    private let received: () async -> Void
    private var talk: Conversation?
    private var ending: Task<Void, Never>?
    private let now: () -> TimeInterval
    private let pause: (Duration) async -> Void
    /// Whether something of iOS is over the app, such as its question about the
    /// local network.
    private let isCovered: () -> Bool
    /// Tells when something comes over the app.
    private let center: NotificationCenter
    /// Something was over the app during the last attempt to connect.
    private var wasCovered = false

    /// How long a computer that doesn't answer is tried again.
    private static let patience: TimeInterval = 8

    init(
        bridge: any PairingBridge, now: @escaping () -> TimeInterval = { Moment.now().uptime },
        pause: @escaping (Duration) async -> Void = { try? await Task.sleep(for: $0) },
        isCovered: @escaping () -> Bool = { UIApplication.shared.applicationState != .active },
        center: NotificationCenter = .default,
        received: @escaping () async -> Void
    ) {
        self.bridge = bridge
        self.now = now
        self.pause = pause
        self.isCovered = isCovered
        self.center = center
        self.received = received
    }

    func scan() {
        state = .scanning(nil)
    }

    /// The text of a QR code the camera found; again and again while it sees
    /// one.
    func found(_ text: String) {
        guard case .scanning(let before) = state else { return }
        let wrong: Problem
        do {
            let code = try bridge.read(text)
            if code.kind() == .add { return start(code) }
            wrong = .pairing(.joinCode)
        } catch CoreError.Failed(.unsupported, _) {
            wrong = .newerCode
        } catch {
            wrong = .notACode
        }
        if wrong != before { state = .scanning(wrong) }
    }

    /// Whether the codes are the same.
    func compared(_ same: Bool) {
        guard let talk, case .talking(var shown) = state else { return }
        shown.answered = true
        state = .talking(shown)
        talk.say(same ? .matches : .differs)
    }

    /// Ends what is going on, and starts over.
    func cancel() {
        state = .steps
        guard let talk else { return }
        self.talk = nil
        talk.say(.cancel)
        bridge.cancel()
    }

    /// Cancels, and returns when nothing goes on any more.
    func stop() async {
        cancel()
        await ending?.value
    }

    private func start(_ code: ScannedCode) {
        let talk = Conversation()
        self.talk = talk
        state = .talking(Talk(step: .connecting))
        let before = ending
        ending = Task {
            // One that was cancelled may take a few seconds to end.
            await before?.value
            async let ended = outcome(code, talk)
            for await (computer, step) in talk.steps where self.talk === talk {
                show(computer, step)
            }
            let end = await ended
            // Whatever the user did meanwhile: it is in the core.
            if case .success(.received) = end { await received() }
            guard self.talk === talk else { return }
            self.talk = nil
            state =
                switch end {
                case .success(.received), .success(.failed(.cancelled)): .steps
                case .success(.added(let computer)): .added(computer)
                case .success(.failed(let reason)): .failed(.pairing(reason))
                case .failure: .failed(.deviceKey)
                }
        }
    }

    private func show(_ computer: String?, _ step: Step) {
        guard case .talking(let before) = state else { return }
        state = .talking(Talk(computer: computer ?? before.computer, step: step))
    }

    /// Talks to the code's computer. iOS asks the user about the local network
    /// at the first connection, and may refuse it before they answer (Apple's
    /// TN3179). Nobody tells the app, so a computer that doesn't answer is
    /// tried again: for as long as something covers the app, and a while after.
    /// An attempt takes a few seconds for each of the code's addresses, so one
    /// that was covered, however briefly, is never the last.
    private func outcome(_ code: ScannedCode, _ talk: Conversation) async -> Result<PairingEnd, any Error> {
        let watch = center.addObserver(
            forName: UIApplication.willResignActiveNotification, object: nil, queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated { self?.wasCovered = true }
        }
        defer {
            center.removeObserver(watch)
            talk.end()
        }
        var last = now() + Self.patience
        while !talk.isCancelled {
            wasCovered = isCovered()
            let end: PairingEnd
            do { end = try await bridge.pair(code, talk) } catch { return .failure(error) }
            guard end == .failed(reason: .notReached) else { return .success(end) }
            while isCovered(), !talk.isCancelled {
                wasCovered = true
                await pause(.milliseconds(300))
            }
            if wasCovered { last = now() + Self.patience }
            if now() >= last { return .success(end) }
            await pause(.seconds(1))
        }
        return .success(.failed(reason: .cancelled))
    }
}
