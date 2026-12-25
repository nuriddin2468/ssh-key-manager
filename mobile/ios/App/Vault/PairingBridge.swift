import Dispatch
import SshkmCore
import Synchronization

/// What the app asks of this iPhone as one of the user's devices; the tests
/// have one of their own.
protocol PairingBridge: Sendable {
    /// Reads the text of a QR code.
    func read(_ text: String) throws -> ScannedCode
    /// Gets the vault from the code's computer, once both users agree. Throws
    /// if this iPhone's device key can't be read.
    func pair(_ code: ScannedCode, _ ui: any ConversationUi) async throws -> PairingEnd
    /// Ends the conversation going on.
    func cancel()
    /// What goes for good with the open vault, as far as this iPhone knows.
    func startOverAhead() async throws -> StartOverAhead
}

/// What the core tells and asks in one conversation. Its thread waits here for
/// the user; the main thread never does.
final class Conversation: ConversationUi {
    /// Where it stands, and the computer's name once it said it.
    let steps: AsyncStream<(computer: String?, step: Step)>
    private let shown: AsyncStream<(computer: String?, step: Step)>.Continuation
    private let given = Mutex(Answer.notYet)
    private let said = DispatchSemaphore(value: 0)

    init() {
        (steps, shown) = AsyncStream.makeStream()
    }

    var isCancelled: Bool { given.withLock { $0 } == .cancel }

    /// The user's answer to the codes. After "cancel" none counts.
    func say(_ answer: Answer) {
        given.withLock { if $0 != .cancel { $0 = answer } }
        said.signal()
    }

    /// Nothing more comes.
    func end() { shown.finish() }

    func show(peer: String?, step: Step) { shown.yield((peer, step)) }

    func answer(waitMs: UInt32) -> Answer {
        _ = said.wait(timeout: .now() + .milliseconds(Int(waitMs)))
        return given.withLock { $0 }
    }

    /// Asked of an iPhone that has the computer's vault already. Its user came
    /// to add it again, and has just said that the codes match: here that is
    /// said to the app itself, and no page could have said it for them.
    func allowAdded(computer _: String, code _: String) -> Bool { given.withLock { $0 } == .matches }

    /// Asked when the vault goes from here to a computer: not here yet either.
    func authorization(waitMs _: UInt32) -> Authorization { .cancel }
}
