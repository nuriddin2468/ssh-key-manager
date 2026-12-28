import Foundation
import SshkmCore
import Synchronization

@testable import SSHKeyManager

/// A code that the core never read.
final class FakeCode: ScannedCode, @unchecked Sendable {
    private let made: CodeKind

    init(_ kind: CodeKind) {
        made = kind
        super.init(noHandle: NoHandle())
    }

    required init(unsafeFromHandle _: UInt64) { fatalError("the core never makes one") }

    override func kind() -> CodeKind { made }
}

/// A computer without the core: what it says and asks is the test's to say.
final class FakeComputer: PairingBridge, Alone {
    typealias Meeting = @Sendable (any ConversationUi) throws -> PairingEnd

    /// How each attempt goes; the last one goes on.
    private let meetings: Mutex<[Meeting]>
    private let counted = Mutex((tries: 0, cancels: 0))
    /// A conversation blocks its thread, as the core's does.
    private let queue = DispatchQueue(label: "computer")

    init(_ meetings: Meeting...) { self.meetings = Mutex(meetings) }

    var tries: Int { counted.withLock { $0.tries } }
    var cancels: Int { counted.withLock { $0.cancels } }

    func read(_ text: String) throws -> ScannedCode {
        switch text {
        case "add": return FakeCode(.add)
        case "join": return FakeCode(.join)
        case "newer": throw CoreError.Failed(code: .unsupported, detail: "made up")
        default: throw CoreError.Failed(code: .invalidInput, detail: "made up")
        }
    }

    func pair(_: ScannedCode, _ ui: any ConversationUi) async throws -> PairingEnd {
        counted.withLock { $0.tries += 1 }
        let meeting = meetings.withLock { $0.count > 1 ? $0.removeFirst() : $0[0] }
        return try await withCheckedThrowingContinuation { ended in
            queue.async { ended.resume(with: Result { try meeting(ui) }) }
        }
    }

    func cancel() { counted.withLock { $0.cancels += 1 } }

    func startOverAhead() -> StartOverAhead { StartOverAhead(onlyHere: [], elsewhere: []) }

    /// Asks until the user answers.
    static func answer(_ ui: any ConversationUi) -> Answer {
        while true {
            let answer = ui.answer(waitMs: 50)
            if answer != .notYet { return answer }
        }
    }
}

/// Has nobody to sync with.
protocol Alone: SyncBridge {}

extension Alone {
    func myDevices(here _: [String]) async throws -> [MyDevice] { [] }
    func recognize(_: [FoundService]) async throws -> [FoundDevice] { [] }
    func presenceNames() async throws -> [String] { [] }
    func listen(_: any SyncUi) async throws -> UInt16 { 0 }
    func stopListening() {}
    func sync(_: FoundDevice, _: any SyncUi) async throws -> SyncEnd { .failed(peer: nil, reason: .cancelled) }
    func turnAuto(_: Bool) {}
    func autoPresent(_: [FoundDevice]) async {}
    func autoChanged() {}
    func autoNext() async -> AutoNext { .idle }
    func autoSync(_: FoundDevice, _: any SyncUi) async throws -> SyncEnd { .failed(peer: nil, reason: .cancelled) }
    func autoReachable(_: Bool) {}
    func rename(_ name: String) async throws -> String { name }
    func remove(_: String) async throws {}
    func value(_: String, _: String, theirs _: Bool) async throws -> String { "" }
    func lossQuestions() async throws -> [LossQuestion] { [] }
    func answer(_: LossQuestion, _: LossAnswer, _: Authorization?) async throws {}
    func isMine(_: String) async throws {}
    func removeReplaced() async {}
    func takeRecoveryKey(_: String) async throws {}
    func hasNewerRecoveryKey() async -> Bool { false }
}
