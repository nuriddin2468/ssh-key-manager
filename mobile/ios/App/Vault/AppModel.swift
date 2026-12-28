import Foundation
import Observation
import SshkmCore

/// All that one folder of the app has: a vault, and this iPhone as one of the
/// devices it goes with.
@MainActor
struct VaultHome: Identifiable {
    let id = UUID()
    let session: VaultSession
    let pairing: PairingModel
    let devices: DevicesModel
    let auto: AutoSync
    let device: any DeviceBridge
    /// Where the user is in it. Kept here, it stays through a lock.
    let place = Place()
    let notices = Notices()

    /// `fill`: iOS's list of logins, which is only for the vault this iPhone has.
    init(
        session: VaultSession, device: any DeviceBridge, discovery: any Discovery = Bonjour(),
        isAuto: Bool = AutoSync.chosen, fill: FillList? = nil
    ) {
        self.session = session
        self.device = device
        auto = AutoSync(bridge: device, session: session, discovery: discovery, isOn: isAuto) { [notices] in
            notices.show($0)
        }
        devices = DevicesModel(bridge: device, session: session, auto: auto, discovery: discovery)
        pairing = PairingModel(bridge: device) { await session.refresh() }
        session.tell = { [weak auto, weak session, notices] event in
            switch event {
            case .opened: auto?.opened()
            case .changed: auto?.changed()
            case .locked:
                auto?.closed()
                notices.clear()
                fill?.forget()
            case .read:
                if let session { fill?.update { try await session.read { try await $0.fillIdentities() } } }
            case .missing: fill?.clear()
            }
        }
    }

    /// The app leaves the screen: the vault locks, and a sync ends with it.
    func leave() {
        devices.leave()
        session.lockInBackground()
    }

    /// As `VaultSession.lockIfIdle`; a running sync counts as use, as the user
    /// may be deciding something in it on the computer.
    func lockIfIdle() async -> TimeInterval {
        if devices.sync.isRunning { session.used() }
        return await session.lockIfIdle()
    }
}

/// The vault this iPhone has and, while the user replaces it with a computer's,
/// the one that is coming: two are never merged.
///
/// The vault here isn't touched until the new one has opened with its master
/// password. Until then the new one has a folder and a device key of its own,
/// so the computer hears nothing of the vault here. Then the two folders swap
/// names in one step (`AppFolder.swap`). So whenever the app ends, the current
/// folder has a whole vault, and the other one only what the next start
/// deletes: a vault that never got here, or the one that was replaced.
@MainActor
@Observable
final class AppModel {
    /// What a folder's vault pairs with; the tests have a computer of their own.
    typealias Devices = @MainActor (AppFolder, PhoneVault) -> any DeviceBridge

    private(set) var home: VaultHome
    /// The one that is to replace it.
    private(set) var next: VaultHome?
    /// The new vault is taking its place.
    private(set) var busy = false
    /// Why the new one couldn't take its place. The old one is here still.
    private(set) var problem: Problem?

    private let parent: URL
    private let deviceKeys: any DeviceKeyStore
    private let faceKeys: any DeviceKeys
    private let devices: Devices
    private let fill: FillList?
    private var cleaning: Task<Void, Never>?
    /// Counts how often the app left the screen.
    private var leaves = 0

    /// Fails every call, with the reason the app words for the user, if the
    /// folder in `parent` can't be made.
    init(
        parent: URL, deviceKeys: any DeviceKeyStore, faceKeys: any DeviceKeys, fill: FillList? = nil,
        devices: Devices? = nil
    ) {
        self.fill = fill
        self.parent = parent
        self.deviceKeys = deviceKeys
        self.faceKeys = faceKeys
        let devices: Devices =
            devices ?? {
                CoreDevice(
                    folder: $0.url, name: DeviceName.chosen, auto: { AutoSync.chosen }, keys: deviceKeys, vault: $1
                )
            }
        self.devices = devices
        let folder = try? AppFolder(in: parent)
        home = Self.home(in: folder, faceKeys, devices, fill)
        guard let folder else { return }
        // iOS keeps the keys of an app that was deleted.
        if folder.isNew {
            deviceKeys.forgetAll()
            cleaning = Task { await faceKeys.forget() }
        }
        try? removeNext()
    }

    /// The app's own.
    static func own() -> AppModel {
        AppModel(
            parent: testFolder.map { .temporaryDirectory.appending(path: $0, directoryHint: .isDirectory) }
                ?? AppGroup.folder,
            deviceKeys: DeviceKeychain(service: service("device-key")),
            faceKeys: Keychain(service: service("vault-unlock")),
            // The extension reads the real folder alone.
            fill: testFolder == nil ? FillList() : nil
        )
    }

    /// What no other device of the user's has: it goes with the vault here.
    func ahead() async throws -> StartOverAhead {
        try await home.device.startOverAhead()
    }

    /// Starts to replace the vault here, which the user confirmed.
    func replace() async throws {
        await cleaning?.value
        try removeNext()
        let next = Self.home(in: try AppFolder(in: parent, .next), nil, devices, nil)
        // Neither vault syncs by itself while one is to take the other's place.
        home.auto.hold(.replacing, true)
        next.auto.hold(.replacing, true)
        self.next = next
    }

    /// The vault here stays. What came goes, or what is coming.
    func keep() {
        guard !busy else { return }
        drop()
    }

    /// Sets the master password of the vault that came. Once that has opened
    /// it, it takes the place of the one here, which goes for good. `false` if
    /// it didn't.
    func finish(_ master: String, again: String) async -> Bool {
        guard let next, !busy else { return false }
        busy = true
        defer { busy = false }
        let before = leaves
        guard await next.session.setMasterPassword(master, again: again) else { return false }
        // Neither may write any more: its path is the other's from here on.
        await next.session.lock()
        await home.session.lock()
        CoreDevice.remember(AppFolder.url(in: parent, .current), in: AppFolder.url(in: parent, .next))
        // Before the vault it is of goes. If that fails, the list is back when
        // the old vault opens.
        await fill?.clear().value
        do {
            try AppFolder.swap(in: parent)
        } catch {
            problem = .storage
            drop()
            return false
        }
        home = Self.home(in: try? AppFolder(in: parent), faceKeys, devices, fill)
        try? removeNext()
        if leaves == before {
            _ = await home.session.unlock(master)
        } else {
            await home.session.refresh()
        }
        self.next = nil
        return true
    }

    func clearProblem() {
        problem = nil
    }

    /// The user did something in the app.
    func used() {
        home.session.used()
        next?.session.used()
    }

    /// The app is on the screen again.
    func cameBack() { fill?.cameBack() }

    /// The app leaves the screen.
    func leave() {
        leaves += 1
        home.leave()
        next?.leave()
    }

    /// Locks the vault each time nobody has used the app for a while. Runs
    /// while the app is on the screen.
    func lockWhenIdle() async {
        while !Task.isCancelled {
            var left = await home.lockIfIdle()
            if let next { left = min(left, await next.lockIfIdle()) }
            // The user may choose a shorter time meanwhile.
            try? await Task.sleep(for: .seconds(min(left, 5)))
        }
    }

    private func drop() {
        guard let next else { return }
        self.next = nil
        home.auto.hold(.replacing, false)
        // A conversation may take a few seconds to end, and write until then.
        cleaning = Task {
            await next.pairing.stop()
            try? removeNext()
        }
    }

    private func removeNext() throws {
        let folder = AppFolder.url(in: parent, .next)
        guard FileManager.default.fileExists(atPath: folder.path) else { return }
        CoreDevice.forgetKey(in: folder, keys: deviceKeys)
        try FileManager.default.removeItem(at: folder)
    }

    /// `faceKeys`: `nil` for a vault on its way, which Face ID doesn't open
    /// yet: the Keychain has the key of the one here.
    private static func home(
        in folder: AppFolder?, _ faceKeys: (any DeviceKeys)?, _ devices: Devices, _ fill: FillList?
    ) -> VaultHome {
        guard let folder else {
            let device = DeviceUnlock(keys: NoFace(), file: nil)
            return VaultHome(session: VaultSession(vault: NoStorage(), device: device), device: NoDevice())
        }
        let vault = PhoneVault(folder: folder.vault.path)
        let device = DeviceUnlock(keys: faceKeys ?? NoFace(), file: faceKeys == nil ? nil : folder.unlock)
        let bridge = devices(folder, vault)
        return VaultHome(
            session: VaultSession(vault: CoreVault(vault), device: device, sync: bridge), device: bridge, fill: fill
        )
    }

    private static func service(_ name: String) -> String {
        [name, testFolder].compactMap(\.self).joined(separator: ".")
    }

    /// The UI test names a folder of its own, so that it never meets the vault
    /// this app has, nor its keys.
    private static var testFolder: String? {
        #if DEBUG
            UserDefaults.standard.string(forKey: "test-folder")
        #else
            nil
        #endif
    }
}
