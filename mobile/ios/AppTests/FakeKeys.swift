import Foundation
import Security
import Synchronization

@testable import SSHKeyManager

/// A Keychain and a face, both made up.
final class FakeKeys: DeviceKeys {
    struct State {
        var biometry: Biometry? = Biometry(kind: .face, state: .ready, enrolment: Data([1]))
        /// What the question ends with, if not with the right face.
        var refusal: DeviceKeyError?
        var full = false
        var kept: [String: Data] = [:]
        var asked = 0
    }

    let state = Mutex(State())

    func biometry() -> Biometry? { state.withLock { $0.biometry } }

    func confirm(_: DevicePrompt) async throws {
        try state.withLock {
            $0.asked += 1
            if let refusal = $0.refusal { throw refusal }
        }
    }

    func keep(_ key: Data, of vault: String) async throws {
        try state.withLock {
            if $0.full { throw DeviceKeyError.failed(.face) }
            $0.kept = [vault: key]
        }
    }

    func key(of vault: String, _ prompt: DevicePrompt) async throws -> Data {
        guard let key = state.withLock({ $0.kept[vault] }) else { throw DeviceKeyError.gone }
        try await confirm(prompt)
        return key
    }

    func forget() async { state.withLock { $0.kept = [:] } }
}

/// Device keys kept in memory.
final class FakeDeviceKeys: DeviceKeyStore {
    let kept = Mutex<[String: Data]>([:])
    let broken = Mutex(false)

    var names: Set<String> { kept.withLock { Set($0.keys) } }

    func key(named name: String) throws -> Data? {
        if broken.withLock({ $0 }) { throw DeviceKeychain.Failure(status: errSecInteractionNotAllowed) }
        return kept.withLock { $0[name] }
    }
    func keep(_ key: Data, named name: String) { kept.withLock { $0[name] = key } }
    func forget(_ name: String) { kept.withLock { $0[name] = nil } }
    func forgetAll() { kept.withLock { $0 = [:] } }
}

/// Both clocks of an iPhone that stands still until the test moves them.
@MainActor
final class FakeClock {
    var now = Moment(wall: 1_000_000, uptime: 5000)

    func passes(_ seconds: TimeInterval) {
        now.wall += seconds
        now.uptime += seconds
    }

    /// Off for a minute, on again for a minute.
    func restarts() {
        now = Moment(wall: now.wall + 120, uptime: 60)
    }
}

extension UnlockFile {
    /// One that no other test has.
    static func made() -> UnlockFile {
        UnlockFile(url: .temporaryDirectory.appending(path: "\(UUID().uuidString).json"))
    }
}

extension VaultSession {
    @MainActor
    static func made(
        _ vault: any VaultBridge, keys: FakeKeys = FakeKeys(), file: UnlockFile = .made(), clock: FakeClock = FakeClock(),
        lockAfter: LockAfter = .minute1, sync: (any SyncBridge)? = nil
    ) -> VaultSession {
        VaultSession(
            vault: vault, device: DeviceUnlock(keys: keys, file: file, now: { clock.now }), sync: sync,
            now: { clock.now },
            lockAfter: { lockAfter }
        )
    }
}
