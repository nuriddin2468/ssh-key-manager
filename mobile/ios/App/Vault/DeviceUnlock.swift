import Foundation
import Observation
import SshkmCore

/// Face ID or Touch ID as a way into the vault: a key slot of the vault whose
/// random key only the Keychain has. The core knows nothing of faces.
///
/// It turns itself off when nothing could open the slot any more, and never
/// for a failure that may pass. The master password is always the other way in,
/// and comes first after a restart and once a week, as on Android.
@MainActor
@Observable
final class DeviceUnlock {
    enum Status: Equatable {
        case off
        case ready
        /// On, but the master password comes first.
        case afterRestart, weekly
        /// It turned itself off (`UnlockRecord.Off`).
        case changed, gone
    }

    private(set) var biometry: Biometry?
    private(set) var status = Status.off
    /// Whether the open vault offers to turn it on.
    private(set) var offered = false

    private let keys: any DeviceKeys
    private let file: UnlockFile?
    private let now: () -> Moment
    private var record = UnlockRecord()
    /// Until then Face ID may be on without anyone knowing: the file is not
    /// written, and neither the key nor a slot goes.
    private var loaded = false
    private var vault: String?

    init(keys: any DeviceKeys, file: UnlockFile?, now: @escaping () -> Moment = Moment.now) {
        self.keys = keys
        self.file = file
        self.now = now
    }

    /// Whether it is on for this vault, also when it can't open it now.
    var isOn: Bool { link != nil }

    private var link: UnlockRecord.Link? {
        record.link.flatMap { $0.vault == vault ? $0 : nil }
    }

    /// Takes in where the vault stands.
    func refresh(_ info: VaultInfo) {
        if !loaded, let file, let saved = try? file.load() {
            record = saved
            loaded = true
        }
        vault = info.vaultId
        // As after a change of the recovery key.
        if let link, !info.deviceSlots.contains(link.slot) { turnedOff(.gone) }
        update()
    }

    /// Says again what it can do now: a week may have passed, or the user was
    /// in the iPhone's Settings.
    func update() {
        biometry = keys.biometry()
        status = current
    }

    private var current: Status {
        guard link != nil else {
            switch record.off {
            case .changed: return .changed
            case .gone: return .gone
            case nil: return .off
            }
        }
        guard biometry?.state == .ready else { return .off }
        switch record.master?.gap(to: now()) {
        case .short: return .ready
        case .week: return .weekly
        case .restart, nil: return .afterRestart
        }
    }

    /// Opens the vault after the face or finger. Where it can't, the lock
    /// screen says why (`status`) and this only ends.
    func unlock(_ bridge: any VaultBridge) async throws {
        try await ask(String(localized: "Unlock the vault"), bridge) { try await bridge.unlockWithDevice($0, $1) }
    }

    /// Makes sure the user is here, by the same key: the vault is open already.
    /// Then does `work`, with the key as their yes.
    func confirm<T>(
        _ reason: String, _ bridge: any VaultBridge, _ work: (Authorization) async -> T
    ) async throws -> T {
        var result: T?
        try await ask(reason, bridge) { slot, key in
            try await bridge.verifyDeviceUnlock(slot, key)
            result = await work(.deviceKey(slotId: slot, key: key))
        }
        guard let result else { throw DeviceKeyError.cancelled }
        return result
    }

    /// Asks for the face or finger and gives `work` the slot and its key.
    private func ask(
        _ reason: String, _ bridge: any VaultBridge, _ work: (String, Data) async throws -> Void
    ) async throws {
        update()
        guard status == .ready, let link else { throw DeviceKeyError.cancelled }
        let prompt = DevicePrompt(reason: reason, cancel: String(localized: "Use master password"))
        do {
            var key = try await keys.key(of: link.vault, prompt)
            defer { key.resetBytes(in: key.startIndex..<key.endIndex) }
            try await work(link.slot, key)
        } catch DeviceKeyError.gone {
            let enrolment = keys.biometry()?.enrolment
            turnedOff(enrolment == link.enrolment ? .gone : .changed)
            throw DeviceKeyError.cancelled
        } catch CoreError.Failed(let code, let detail) {
            // Also what missing key slots say, which is the vault's trouble.
            let here = try await bridge.info().vaultId != nil
            guard here, code == .wrongPassphrase || code == .notFound else {
                throw CoreError.Failed(code: code, detail: detail)
            }
            turnedOff(.gone)
            throw DeviceKeyError.cancelled
        }
    }

    /// Turns it on for the open vault, after the face or finger.
    func turnOn(_ bridge: any VaultBridge) async throws {
        guard let vault, let biometry else { return }
        // The new key would take the place of one that may be there.
        guard loaded else { throw CocoaError(.fileReadUnknown) }
        let reason = String(localized: "Turn on unlocking with \(biometry.kind.name)")
        try await keys.confirm(DevicePrompt(reason: reason))
        var new = try await bridge.enableDeviceUnlock()
        defer { new.key.resetBytes(in: new.key.startIndex..<new.key.endIndex) }
        do {
            try await keys.keep(new.key, of: vault)
            var next = record
            next.link = .init(vault: vault, slot: new.slotId, enrolment: keys.biometry()?.enrolment)
            next.off = nil
            next.answered = true
            try save(next)
        } catch {
            await keys.forget()
            try? await bridge.disableDeviceUnlock(new.slotId)
            throw error
        }
        offered = false
        update()
    }

    func turnOff(_ bridge: any VaultBridge) async throws {
        guard let link else { return }
        try await bridge.disableDeviceUnlock(link.slot)
        await keys.forget()
        change { $0.link = nil }
        update()
    }

    func decline() {
        offered = false
        change { $0.answered = true }
    }

    /// The master password opened the vault: its week starts anew, and slots
    /// that nothing opens any more go.
    func masterTyped(_ bridge: any VaultBridge) async {
        guard loaded else { return }
        change {
            $0.master = now()
            $0.off = nil
            // Of key slots that are no more.
            if link == nil { $0.link = nil }
        }
        update()
        offered = !isOn && record.answered != true && biometry?.state == .ready
        if !isOn { await keys.forget() }
        guard let slots = try? await bridge.info().deviceSlots else { return }
        for slot in slots where slot != link?.slot { try? await bridge.disableDeviceUnlock(slot) }
    }

    /// Nothing opens the slot any more. It is offered again.
    private func turnedOff(_ why: UnlockRecord.Off) {
        change {
            $0.link = nil
            $0.off = why
            $0.answered = nil
        }
        status = current
    }

    /// What couldn't be saved holds until the app ends.
    private func change(_ work: (inout UnlockRecord) -> Void) {
        var next = record
        work(&next)
        do { try save(next) } catch { record = next }
    }

    private func save(_ next: UnlockRecord) throws {
        guard loaded, let file else { throw CocoaError(.fileWriteUnknown) }
        try file.save(next)
        record = next
    }
}
