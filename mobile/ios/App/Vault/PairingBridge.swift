import Foundation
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

/// The core's side of it. A conversation blocks until it ends, the user's
/// answers included, so it has a queue of its own.
///
/// The device key names this iPhone to the user's computers. It is made when
/// first needed and kept in the Keychain under its public half, which the
/// app's folder remembers: a key that an earlier install left is never taken
/// for this one's.
actor CoreDevice: PairingBridge {
    private let queue = DispatchSerialQueue(label: "dev.sshkeymanager.device", qos: .userInitiated)
    /// The file with the public half of the device key; next to it is what sync
    /// keeps.
    private let remembered: URL
    private let name: String
    private let keys: any DeviceKeyStore
    private let vault: PhoneVault
    private let hosts: HostStore
    /// Set once the key is read or made.
    private let made = Mutex<PhoneDevice?>(nil)

    nonisolated var unownedExecutor: UnownedSerialExecutor { queue.asUnownedSerialExecutor() }

    /// `folder`: where the app keeps what is private to it; `name`: what the
    /// computers call this iPhone.
    init(folder: URL, name: String, keys: any DeviceKeyStore, vault: PhoneVault) {
        remembered = Self.remembered(in: folder)
        self.name = name
        self.keys = keys
        self.vault = vault
        hosts = HostStore(folder: folder.appending(path: "hosts", directoryHint: .isDirectory).path)
    }

    nonisolated func read(_ text: String) throws -> ScannedCode {
        try readCode(text: text, networks: LocalNetworks.current())
    }

    func pair(_ code: ScannedCode, _ ui: any ConversationUi) throws -> PairingEnd {
        try device().pair(code: code, ui: ui)
    }

    nonisolated func cancel() {
        made.withLock { $0 }?.cancel()
    }

    func startOverAhead() throws -> StartOverAhead { try device().startOverAhead() }

    /// Deletes the device key of the app's folder `folder`, which goes too.
    static func forgetKey(in folder: URL, keys: any DeviceKeyStore) {
        guard let name = try? text(remembered(in: folder)) else { return }
        keys.forget(name)
    }

    /// This iPhone's public key, in base64.
    func key() throws -> String { try device().key() }

    private func device() throws -> PhoneDevice {
        if let device = made.withLock({ $0 }) { return device }
        let device: PhoneDevice
        if let known = try Self.text(remembered), var secret = try keys.key(named: known) {
            defer { secret.resetBytes(in: secret.startIndex..<secret.endIndex) }
            device = try core(secret)
        } else {
            var secret = try newDeviceKey()
            defer { secret.resetBytes(in: secret.startIndex..<secret.endIndex) }
            device = try core(secret)
            try FileManager.default.createDirectory(
                at: remembered.deletingLastPathComponent(), withIntermediateDirectories: true
            )
            // First its name: a key that nothing names would never go.
            try Data(device.key().utf8).write(to: remembered, options: [.atomic, .completeFileProtection])
            try keys.keep(secret, named: device.key())
        }
        made.withLock { $0 = device }
        return device
    }

    private func core(_ secret: Data) throws -> PhoneDevice {
        let folder = remembered.deletingLastPathComponent().path
        return try PhoneDevice(folder: folder, deviceKey: secret, name: name, vault: vault, hosts: hosts)
    }

    private static func remembered(in folder: URL) -> URL { folder.appending(path: "device/key") }

    /// `nil` when there is no such file; throws when it can't be read now.
    private static func text(_ file: URL) throws -> String? {
        do {
            return try String(contentsOf: file, encoding: .utf8)
        } catch CocoaError.fileReadNoSuchFile {
            return nil
        }
    }
}

/// Stands in for it when the app can't make its folder.
struct NoDevice: PairingBridge {
    func read(_ text: String) throws -> ScannedCode { try readCode(text: text, networks: LocalNetworks.current()) }
    func pair(_: ScannedCode, _: any ConversationUi) async throws -> PairingEnd { throw CocoaError(.fileWriteUnknown) }
    func cancel() {}
    func startOverAhead() async throws -> StartOverAhead { throw CocoaError(.fileReadUnknown) }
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

    /// Asked of an iPhone that has the computer's vault already, which this
    /// app doesn't offer to add yet.
    func allowAdded(computer _: String, code _: String) -> Bool { false }

    /// Asked when the vault goes from here to a computer: not here yet either.
    func authorization(waitMs _: UInt32) -> Authorization { .cancel }
}
