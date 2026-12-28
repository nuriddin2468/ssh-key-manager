import Foundation
import LocalAuthentication
import Security

/// Face ID or Touch ID, whichever this iPhone has.
struct Biometry: Equatable, Sendable {
    enum Kind: Sendable {
        case face, touch

        /// Apple's name for it, the same in every language.
        var name: String { self == .face ? "Face ID" : "Touch ID" }
        var icon: String { self == .face ? "faceid" : "touchid" }
    }

    enum State: Sendable {
        case ready
        /// No face or finger is set up, or the iPhone has no passcode.
        case notSetUp
        /// The user doesn't let this app use it.
        case denied
    }

    var kind: Kind
    var state: State
    /// Another one once a face or finger was added or removed, and sometimes
    /// after a new iOS. So it only words why the key is gone.
    var enrolment: Data?
}

enum DeviceKeyError: Error, Equatable {
    /// The user, or iOS as the app left the screen, ended the question.
    case cancelled
    /// iOS asks for the iPhone's passcode first.
    case lockedOut(Biometry.Kind)
    case failed(Biometry.Kind)
    /// There is no key, or a face or finger set up later made it useless.
    case gone
}

/// What iOS's question says.
struct DevicePrompt: Sendable {
    var reason: String
    /// The other way in, on the button that ends the question.
    var cancel: String?
}

/// Where the key of the vault's device slot is kept; the tests have a place
/// of their own.
protocol DeviceKeys: Sendable {
    /// `nil` on an iPhone with neither.
    func biometry() -> Biometry?
    /// Asks for the face or finger, to be sure the user is here.
    func confirm(_ prompt: DevicePrompt) async throws
    /// Keeps the key of this vault, in place of any other.
    func keep(_ key: Data, of vault: String) async throws
    /// The key, after the face or finger.
    func key(of vault: String, _ prompt: DevicePrompt) async throws -> Data
    func forget() async
}

/// Where no vault is that Face ID could open.
struct NoFace: DeviceKeys {
    func biometry() -> Biometry? { nil }
    func confirm(_: DevicePrompt) async throws { throw DeviceKeyError.gone }
    func keep(_: Data, of _: String) async throws { throw DeviceKeyError.gone }
    func key(of _: String, _: DevicePrompt) async throws -> Data { throw DeviceKeyError.gone }
    func forget() async {}
}

/// The Keychain, in the part the AutoFill extension can read too. The key is
/// there only for the face or fingers set up when it
/// was kept, only on this iPhone, and only as long as it has a passcode: iOS
/// drops it with any of these. The passcode doesn't open it; the master
/// password is the other way in.
///
/// The Keychain's calls block, so they have a queue of their own.
actor Keychain: DeviceKeys {
    private let queue = DispatchSerialQueue(label: "dev.sshkeymanager.keychain", qos: .userInitiated)
    private let service: String
    private let group: String

    nonisolated var unownedExecutor: UnownedSerialExecutor { queue.asUnownedSerialExecutor() }

    init(service: String = "vault-unlock", group: String = AppGroup.name) {
        self.service = service
        self.group = group
    }

    nonisolated func biometry() -> Biometry? {
        let context = LAContext()
        var error: NSError?
        let ready = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
        guard let kind = Self.kind(context) else { return nil }
        let state: Biometry.State =
            switch (error as? LAError)?.code {
            // Too many tries: it is on, and the question itself says so.
            case _ where ready, .biometryLockout: .ready
            case .biometryNotAvailable: .denied
            default: .notSetUp
            }
        return Biometry(kind: kind, state: state, enrolment: context.domainState.biometry.stateHash)
    }

    func confirm(_ prompt: DevicePrompt) async throws {
        _ = try await asked(prompt)
    }

    func keep(_ key: Data, of vault: String) throws {
        guard
            let access = SecAccessControlCreateWithFlags(
                nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .biometryCurrentSet, nil
            )
        else { throw failure }
        forget()
        var item = query(vault)
        item[kSecAttrAccessControl] = access
        item[kSecValueData] = key
        guard SecItemAdd(item as CFDictionary, nil) == errSecSuccess else { throw failure }
    }

    func key(of vault: String, _ prompt: DevicePrompt) async throws -> Data {
        // Without asking for a face that couldn't open anything.
        guard has(vault) else { throw DeviceKeyError.gone }
        var item = query(vault)
        item[kSecReturnData] = true
        // The Keychain takes the answer just given and asks no more.
        item[kSecUseAuthenticationContext] = try await asked(prompt)
        var found: CFTypeRef?
        switch SecItemCopyMatching(item as CFDictionary, &found) {
        case errSecSuccess:
            guard let key = found as? Data else { throw failure }
            return key
        // Refused although the user was recognised: it isn't of this face.
        case errSecItemNotFound, errSecAuthFailed: throw DeviceKeyError.gone
        case errSecUserCanceled: throw DeviceKeyError.cancelled
        default: throw failure
        }
    }

    /// All of them: the app has one vault. One that a deleted app left behind
    /// goes too, as iOS keeps those.
    func forget() {
        SecItemDelete([kSecClass: kSecClassGenericPassword, kSecAttrService: service] as CFDictionary)
    }

    private func query(_ vault: String) -> [CFString: Any] {
        [
            kSecClass: kSecClassGenericPassword, kSecAttrAccessGroup: group, kSecAttrService: service,
            kSecAttrAccount: vault,
        ]
    }

    private func has(_ vault: String) -> Bool {
        let silent = LAContext()
        silent.interactionNotAllowed = true
        var item = query(vault)
        item[kSecUseAuthenticationContext] = silent
        return SecItemCopyMatching(item as CFDictionary, nil) != errSecItemNotFound
    }

    private func asked(_ prompt: DevicePrompt) async throws -> LAContext {
        let context = LAContext()
        context.localizedCancelTitle = prompt.cancel
        // No "Enter Password" beside it: it would mean the iPhone's passcode.
        context.localizedFallbackTitle = ""
        do {
            _ = try await context.evaluatePolicy(
                .deviceOwnerAuthenticationWithBiometrics, localizedReason: prompt.reason
            )
        } catch {
            switch (error as? LAError)?.code {
            case .userCancel, .systemCancel, .appCancel, .userFallback: throw DeviceKeyError.cancelled
            case .biometryLockout: throw DeviceKeyError.lockedOut(Self.kind(context) ?? .face)
            default: throw DeviceKeyError.failed(Self.kind(context) ?? .face)
            }
        }
        return context
    }

    private var failure: DeviceKeyError { .failed(biometry()?.kind ?? .face) }

    private static func kind(_ context: LAContext) -> Biometry.Kind? {
        switch context.biometryType {
        case .faceID: .face
        case .touchID: .touch
        default: nil
        }
    }
}
