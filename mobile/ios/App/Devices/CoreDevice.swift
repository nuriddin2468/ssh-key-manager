import Foundation
import SshkmCore
import Synchronization

/// This iPhone as one of the user's devices, as the core has it.
///
/// The device key names this iPhone to the user's computers. It is made when
/// first needed and kept in the Keychain under its public half, which the
/// app's folder remembers: a key that an earlier install left is never taken
/// for this one's.
actor CoreDevice: DeviceBridge {
    private let queue = DispatchSerialQueue(label: "dev.sshkeymanager.device", qos: .userInitiated)
    /// A conversation blocks until it ends, the user's answers included, so it
    /// has a queue of its own. The core has one at a time.
    private let conversations = DispatchQueue(
        label: "dev.sshkeymanager.device.conversations", qos: .userInitiated, attributes: .concurrent
    )
    /// What sync keeps, and which key and name are this iPhone's.
    private let folder: URL
    private let name: String
    /// Whether the user has automatic syncs on.
    private let auto: @Sendable () -> Bool
    private let keys: any DeviceKeyStore
    private let vault: PhoneVault
    private let hosts: HostStore
    /// Set once the key is read or made.
    private let made = Mutex<PhoneDevice?>(nil)

    nonisolated var unownedExecutor: UnownedSerialExecutor { queue.asUnownedSerialExecutor() }

    /// `folder`: where the app keeps what is private to it; `name`: what the
    /// computers call this iPhone.
    init(
        folder: URL, name: String, auto: @escaping @Sendable () -> Bool = { false }, keys: any DeviceKeyStore,
        vault: PhoneVault
    ) {
        self.folder = Self.folder(in: folder)
        self.name = name
        self.auto = auto
        self.keys = keys
        self.vault = vault
        hosts = HostStore(folder: folder.appending(path: "hosts", directoryHint: .isDirectory).path)
    }

    nonisolated func read(_ text: String) throws -> ScannedCode {
        try readCode(text: text, networks: LocalNetworks.current())
    }

    func pair(_ code: ScannedCode, _ ui: any ConversationUi) async throws -> PairingEnd {
        try await converse { $0.pair(code: code, ui: ui) }
    }

    func sync(_ device: FoundDevice, _ ui: any SyncUi) async throws -> SyncEnd {
        try await converse { $0.sync(device: device, ui: ui) }
    }

    nonisolated func cancel() {
        made.withLock { $0 }?.cancel()
    }

    nonisolated func turnAuto(_ on: Bool) {
        made.withLock { $0 }?.setAutoSync(on: on, byUser: true)
    }

    func autoPresent(_ found: [FoundDevice]) {
        made.withLock { $0 }?.autoPresent(found: found)
    }

    nonisolated func autoChanged() {
        made.withLock { $0 }?.autoChanged()
    }

    func autoNext() -> AutoNext { made.withLock { $0 }?.autoNext() ?? .idle }

    func autoSync(_ device: FoundDevice, _ ui: any SyncUi) async throws -> SyncEnd {
        try await converse { $0.autoSync(device: device, ui: ui) }
    }

    nonisolated func autoReachable(_ reachable: Bool) {
        made.withLock { $0 }?.setAutoReachable(reachable: reachable)
    }

    func startOverAhead() throws -> StartOverAhead { try device().startOverAhead() }

    func myDevices(here: [String]) throws -> [MyDevice] { try device().myDevices(here: here) }

    func recognize(_ services: [FoundService]) throws -> [FoundDevice] {
        try device().recognize(services: services, networks: LocalNetworks.current())
    }

    func presenceNames() throws -> [String] { try device().presenceNames() }

    func listen(_ ui: any SyncUi) throws -> UInt16 { try device().listen(networks: LocalNetworks.current(), ui: ui) }

    nonisolated func stopListening() {
        made.withLock { $0 }?.stopListening()
    }

    func rename(_ name: String) throws -> String {
        let device = try device()
        device.setName(name: name)
        return device.name()
    }

    func remove(_ device: String) throws { try self.device().removeDevice(device: device) }

    func value(_ item: String, _ field: String, theirs: Bool) throws -> String {
        try device().syncValue(item: item, field: field, theirs: theirs)
    }

    func lossQuestions() throws -> [LossQuestion] { try device().lossQuestions() }

    func answer(_ question: LossQuestion, _ answer: LossAnswer, _ yes: Authorization?) throws {
        try device().answerLoss(device: question.device.key, by: question.by.key, answer: answer, yes: yes)
    }

    func isMine(_ device: String) throws { try self.device().areMine(devices: [device]) }

    func removeReplaced() {
        guard let device = try? device(), let old = try? Self.text(Self.replaced(in: folder)) else { return }
        let left = old.split(separator: "\n").map(String.init).filter {
            // One that failed goes the next time.
            guard let done = try? device.retire(oldKey: $0) else { return true }
            return done == .notYet
        }
        try? Self.remember(replaced: left, in: folder)
    }

    func takeRecoveryKey(_ master: String) throws {
        guard vault.recoveryWaits(folder: folder.path) else { return }
        _ = try device().useRecoveryKey(master: master)
    }

    func hasNewerRecoveryKey() -> Bool { vault.newerRecoveryKeyWaits(folder: folder.path) }

    /// This iPhone's public key, in base64.
    func key() throws -> String { try device().key() }

    /// Deletes the device key of the app's folder `folder`, which goes too.
    static func forgetKey(in folder: URL, keys: any DeviceKeyStore) {
        guard let name = try? text(key(in: Self.folder(in: folder))) else { return }
        keys.forget(name)
    }

    /// Remembers in the app's folder `new` what this iPhone was in `old`, whose
    /// place it takes: the user's other devices list it until this one, once it
    /// is among them, removes it.
    static func remember(_ old: URL, in new: URL) {
        let (old, new) = (folder(in: old), folder(in: new))
        guard let key = try? text(key(in: old)) else { return }
        let before = (try? text(replaced(in: old))).map { $0.split(separator: "\n").map(String.init) } ?? []
        // Without it only a device too many is listed, which the user can
        // remove.
        try? remember(replaced: before + [key], in: new)
    }

    private func converse<T: Sendable>(
        _ work: @escaping @Sendable (PhoneDevice) throws -> T
    ) async throws -> T {
        let device = try device()
        return try await withCheckedThrowingContinuation { ended in
            conversations.async { ended.resume(with: Result { try work(device) }) }
        }
    }

    private func device() throws -> PhoneDevice {
        if let device = made.withLock({ $0 }) { return device }
        let device: PhoneDevice
        if let known = try Self.text(Self.key(in: folder)), var secret = try keys.key(named: known) {
            defer { secret.resetBytes(in: secret.startIndex..<secret.endIndex) }
            device = try core(secret)
        } else {
            var secret = try newDeviceKey()
            defer { secret.resetBytes(in: secret.startIndex..<secret.endIndex) }
            device = try core(secret)
            // First its name: a key that nothing names would never go.
            try Self.write(device.key(), to: Self.key(in: folder))
            try keys.keep(secret, named: device.key())
        }
        // The user didn't turn it on just now: the devices found are due at
        // once.
        if auto() { device.setAutoSync(on: true, byUser: false) }
        made.withLock { $0 = device }
        return device
    }

    private func core(_ secret: Data) throws -> PhoneDevice {
        try PhoneDevice(folder: folder.path, deviceKey: secret, name: name, vault: vault, hosts: hosts)
    }

    private static func folder(in app: URL) -> URL { app.appending(path: "device", directoryHint: .isDirectory) }

    /// The file with the public half of the device key.
    private static func key(in folder: URL) -> URL { folder.appending(path: "key") }

    /// The file with the public halves of the keys this iPhone had before, a
    /// line each.
    private static func replaced(in folder: URL) -> URL { folder.appending(path: "replaced") }

    private static func remember(replaced keys: [String], in folder: URL) throws {
        if keys.isEmpty {
            try FileManager.default.removeItem(at: replaced(in: folder))
        } else {
            try write(keys.joined(separator: "\n"), to: replaced(in: folder))
        }
    }

    private static func write(_ text: String, to file: URL) throws {
        try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data(text.utf8).write(to: file, options: [.atomic, .completeFileProtection])
    }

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
struct NoDevice: DeviceBridge {
    func read(_ text: String) throws -> ScannedCode { try readCode(text: text, networks: LocalNetworks.current()) }
    func pair(_: ScannedCode, _: any ConversationUi) async throws -> PairingEnd { throw CocoaError(.fileWriteUnknown) }
    func sync(_: FoundDevice, _: any SyncUi) async throws -> SyncEnd { throw CocoaError(.fileReadUnknown) }
    func cancel() {}
    func turnAuto(_: Bool) {}
    func autoPresent(_: [FoundDevice]) async {}
    func autoChanged() {}
    func autoNext() async -> AutoNext { .idle }
    func autoSync(_: FoundDevice, _: any SyncUi) async throws -> SyncEnd { throw CocoaError(.fileReadUnknown) }
    func autoReachable(_: Bool) {}
    func startOverAhead() async throws -> StartOverAhead { throw CocoaError(.fileReadUnknown) }
    func myDevices(here _: [String]) async throws -> [MyDevice] { throw CocoaError(.fileReadUnknown) }
    func recognize(_: [FoundService]) async throws -> [FoundDevice] { [] }
    func presenceNames() async throws -> [String] { [] }
    func listen(_: any SyncUi) async throws -> UInt16 { throw CocoaError(.fileReadUnknown) }
    func stopListening() {}
    func rename(_: String) async throws -> String { throw CocoaError(.fileWriteUnknown) }
    func remove(_: String) async throws { throw CocoaError(.fileWriteUnknown) }
    func value(_: String, _: String, theirs _: Bool) async throws -> String { throw CocoaError(.fileReadUnknown) }
    func lossQuestions() async throws -> [LossQuestion] { [] }
    func answer(_: LossQuestion, _: LossAnswer, _: Authorization?) async throws { throw CocoaError(.fileWriteUnknown) }
    func isMine(_: String) async throws { throw CocoaError(.fileWriteUnknown) }
    func removeReplaced() async {}
    func takeRecoveryKey(_: String) async throws {}
    func hasNewerRecoveryKey() async -> Bool { false }
}
