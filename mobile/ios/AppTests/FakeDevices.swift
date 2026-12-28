import Foundation
import SshkmCore
import Synchronization

@testable import SSHKeyManager

/// The user's devices without the core or a network.
final class FakeDevices: DeviceBridge {
    struct State {
        var devices: [MyDevice] = []
        /// The keys of those that are the user's, by the name of their service.
        var known: [String: String] = [:]
        var names = ["name 1"]
        var listens = 0
        var isListening = false
        /// What a device that connects talks to.
        var talk: (any SyncUi)?
        var refusal: ErrorCode?
        var renamed: [String] = []
        var removed: [String] = []
        var questions: [LossQuestion] = []
        /// The answers to them, with the user's yes.
        var answers: [(LossAnswer, Authorization?)] = []
        var mine: [String] = []
        /// How often it removed what the iPhone was before.
        var retired = 0
        var cancels = 0
        /// The master password that took a waiting recovery key.
        var master: String?
        var hasNewerKey = false

        var isAuto = false
        var isReachable = false
        /// The devices found, by key, each time automatic syncs heard of them.
        var present: [[String]] = []
        /// Those an automatic sync is due with once they are found.
        var due: [String] = []
        /// When the next one is due, in seconds.
        var after: TimeInterval?
        /// How often an automatic sync was begun, and those that went on.
        var begun = 0
        var synced: [String] = []
        var changes = 0
    }

    typealias Meeting = @Sendable (FoundDevice, any SyncUi) throws -> SyncEnd

    let state = Mutex(State())
    /// Hold what these two do until the test lets it go on.
    let recognizing = Gate()
    let presenting = Gate()
    private let meeting: Meeting
    /// A sync blocks its thread, as the core's does.
    private let queue = DispatchQueue(label: "devices")

    init(_ devices: [MyDevice] = [], _ meeting: @escaping Meeting = { _, _ in .failed(peer: nil, reason: .cancelled) }) {
        self.meeting = meeting
        state.withLock { $0.devices = devices }
    }

    subscript<T: Sendable>(_ path: KeyPath<State, T> & Sendable) -> T { state.withLock { $0[keyPath: path] } }

    func read(_: String) throws -> ScannedCode { FakeCode(.add) }
    func pair(_: ScannedCode, _: any ConversationUi) async throws -> PairingEnd { .failed(reason: .cancelled) }
    func startOverAhead() async throws -> StartOverAhead { StartOverAhead(onlyHere: [], elsewhere: []) }

    func myDevices(here _: [String]) async throws -> [MyDevice] { self[\.devices] }
    func recognize(_ services: [FoundService]) async throws -> [FoundDevice] {
        await recognizing.pass()
        let known = self[\.known]
        return services.compactMap { service in
            known[service.name].map { FoundDevice(key: $0, addresses: service.addresses, under: nil) }
        }
    }
    func presenceNames() async throws -> [String] { self[\.names] }
    func listen(_ ui: any SyncUi) async throws -> UInt16 {
        state.withLock {
            $0.listens += 1
            $0.isListening = true
            $0.talk = ui
            return UInt16(40000 + $0.listens)
        }
    }
    func stopListening() { state.withLock { $0.isListening = false } }
    func sync(_ device: FoundDevice, _ ui: any SyncUi) async throws -> SyncEnd {
        try await withCheckedThrowingContinuation { ended in
            queue.async { [meeting] in ended.resume(with: Result { try meeting(device, ui) }) }
        }
    }
    func cancel() { state.withLock { $0.cancels += 1 } }

    func turnAuto(_ on: Bool) { state.withLock { $0.isAuto = on } }
    func autoPresent(_ found: [FoundDevice]) async {
        await presenting.pass()
        state.withLock { $0.present.append(found.map(\.key)) }
    }
    func autoChanged() { state.withLock { $0.changes += 1 } }
    func autoNext() async -> AutoNext {
        state.withLock { state in
            if let key = state.due.first(where: { state.present.last?.contains($0) == true }) { return .sync(key: key) }
            return state.after.map { .at(afterMs: UInt64($0 * 1000)) } ?? .idle
        }
    }
    func autoSync(_ device: FoundDevice, _ ui: any SyncUi) async throws -> SyncEnd {
        try await withCheckedThrowingContinuation { ended in
            queue.async { [self] in
                state.withLock { $0.begun += 1 }
                // As the core does: once it has its turn.
                guard ui.takesAuto() else { return ended.resume(returning: .failed(peer: nil, reason: .cancelled)) }
                state.withLock {
                    $0.synced.append(device.key)
                    $0.due.removeAll { $0 == device.key }
                }
                ended.resume(with: Result { try meeting(device, ui) })
            }
        }
    }
    func autoReachable(_ reachable: Bool) { state.withLock { $0.isReachable = reachable } }

    func rename(_ name: String) async throws -> String {
        state.withLock { $0.renamed.append(name) }
        return name.trimmingCharacters(in: .whitespaces)
    }
    func remove(_ device: String) async throws {
        try state.withLock {
            if let code = $0.refusal { throw CoreError.Failed(code: code, detail: "made up") }
            $0.removed.append(device)
            $0.devices.removeAll { $0.key == device }
        }
    }
    func value(_ item: String, _ field: String, theirs: Bool) async throws -> String {
        "\(item) \(field) \(theirs ? "there" : "here")"
    }
    func lossQuestions() async throws -> [LossQuestion] { self[\.questions] }
    func answer(_ question: LossQuestion, _ answer: LossAnswer, _ yes: Authorization?) async throws {
        try state.withLock {
            if let code = $0.refusal { throw CoreError.Failed(code: code, detail: "made up") }
            $0.answers.append((answer, yes))
            $0.questions.removeAll { $0 == question }
        }
    }
    func isMine(_ device: String) async throws { state.withLock { $0.mine.append(device) } }
    func removeReplaced() async { state.withLock { $0.retired += 1 } }
    func takeRecoveryKey(_ master: String) async throws { state.withLock { $0.master = master } }
    func hasNewerRecoveryKey() async -> Bool { self[\.hasNewerKey] }
}

/// Holds whoever comes while it is closed, cancelled or not.
final class Gate: Sendable {
    private let state = Mutex((isClosed: false, held: [CheckedContinuation<Void, Never>]()))

    var isHolding: Bool { state.withLock { !$0.held.isEmpty } }

    func close() { state.withLock { $0.isClosed = true } }
    func open() {
        let held = state.withLock { state in
            defer { state = (false, []) }
            return state.held
        }
        for one in held { one.resume() }
    }
    func pass() async {
        await withCheckedContinuation { one in
            let isHeld = state.withLock { state in
                if state.isClosed { state.held.append(one) }
                return state.isClosed
            }
            if !isHeld { one.resume() }
        }
    }
}

/// Time that passes only as the test says.
@MainActor
final class FakeTime {
    private(set) var now: TimeInterval = 5000
    private var pauses: [UUID: (until: TimeInterval, over: CheckedContinuation<Void, Never>)] = [:]

    /// How long each pause going on has left.
    var left: [TimeInterval] { pauses.values.map { $0.until - now }.sorted() }

    func pause(_ length: Duration) async {
        let id = UUID()
        let until = now + TimeInterval(length.components.seconds) + Double(length.components.attoseconds) / 1e18
        await withTaskCancellationHandler {
            await withCheckedContinuation { over in
                if Task.isCancelled { over.resume() } else { pauses[id] = (until, over) }
            }
        } onCancel: {
            Task { @MainActor in self.end(id) }
        }
    }

    func passes(_ seconds: TimeInterval) {
        now += seconds
        for (id, pause) in pauses where pause.until <= now { end(id) }
    }

    private func end(_ id: UUID) { pauses.removeValue(forKey: id)?.over.resume() }
}

/// A network the test says everything about.
final class FakeNetwork: Discovery {
    struct State {
        var looks = 0
        var isLooking = false
        /// The names announced now, each time with their port.
        var announced: [[String]] = []
        var ports: [UInt16] = []
        var isAnnounced = false
        /// Whether Bonjour takes the names.
        var takes = true
        var told: AsyncStream<Found>.Continuation?
    }

    let state = Mutex(State())

    subscript<T: Sendable>(_ path: KeyPath<State, T> & Sendable) -> T { state.withLock { $0[keyPath: path] } }

    func finds(_ what: Found) { _ = state.withLock { $0.told }?.yield(what) }

    func look() -> AsyncStream<Found> {
        let (stream, told) = AsyncStream.makeStream(of: Found.self)
        state.withLock {
            $0.looks += 1
            $0.isLooking = true
            $0.told = told
        }
        told.onTermination = { [weak self] _ in self?.state.withLock { $0.isLooking = false } }
        return stream
    }

    func announce(_ names: [String], port: UInt16) -> AsyncStream<Bool> {
        let (stream, told) = AsyncStream.makeStream(of: Bool.self)
        let takes = state.withLock {
            $0.announced.append(names)
            $0.ports.append(port)
            $0.isAnnounced = true
            return $0.takes
        }
        told.onTermination = { [weak self] _ in self?.state.withLock { $0.isAnnounced = false } }
        told.yield(takes)
        return stream
    }
}

extension MyDevice {
    /// A made-up device; its name is its key too.
    static func made(_ name: String, this: Bool = false, lastSync: String? = nil) -> MyDevice {
        MyDevice(key: name, name: name, this: this, phone: this, lastSync: lastSync, learnedFrom: nil)
    }
}

extension DeviceKnown {
    /// A made-up device; its name is its key too.
    static func made(_ name: String, _ change: (inout DeviceKnown) -> Void = { _ in }) -> DeviceKnown {
        var device = DeviceKnown(
            key: name, name: name, firstName: nil, phone: false, since: "2026-05-03T10:00:00Z", from: nil,
            addedHere: false
        )
        change(&device)
        return device
    }
}

extension SyncReview {
    /// One with nothing in it, but for what `change` puts there.
    static func made(_ change: (inout SyncReview) -> Void = { _ in }) -> SyncReview {
        var review = SyncReview(
            hostConflicts: [], riskyHosts: [], hostDeletions: [], vaultConflicts: [], riskyVault: [], vaultDeletions: []
        )
        change(&review)
        return review
    }
}

extension FoundService {
    static func made(_ name: String) -> FoundService {
        FoundService(name: name, addresses: ["192.0.2.7"], port: 4000, version: "2")
    }
}

extension SyncReport {
    /// Of a sync that changed nothing, but for what `change` says.
    static func made(_ change: (inout SyncReport) -> Void = { _ in }) -> SyncReport {
        let none = Counts(added: 0, changed: 0, removed: 0)
        var report = SyncReport(
            hosts: none, keysAdded: 0, keysDiffer: [], devicesAdded: [], deferred: 0, deferredThere: 0, conflicts: 0,
            failed: 0, logins: none, environments: none, shared: none, folders: none, vaultNotSynced: nil, there: nil,
            record: nil
        )
        change(&report)
        return report
    }
}
