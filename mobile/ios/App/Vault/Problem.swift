import Foundation
import SshkmCore

/// What to tell the user when something didn't work.
enum Problem: Equatable {
    case emptyMaster
    case mismatch
    case wrongMaster
    case emptyRecoveryKey
    case wrongRecoveryKey
    case tooManyAttempts
    case conflict
    case keysMismatch
    case storage
    case emptyTitle
    case badOtp
    case gone
    case noSuchPassword
    /// Face ID or Touch ID, by its name.
    case faceFailed(String)
    case faceLockedOut(String)
    case other

    /// `nil` when the user ended it: there is nothing to tell.
    static func telling(_ error: any Error) -> Problem? {
        error as? DeviceKeyError == .cancelled ? nil : Problem(error)
    }

    /// The core's `detail` is English for developers and never shown.
    init(_ error: any Error) {
        switch error as? DeviceKeyError {
        case .lockedOut(let kind):
            self = .faceLockedOut(kind.name)
            return
        case .failed(let kind):
            self = .faceFailed(kind.name)
            return
        default: break
        }
        guard case CoreError.Failed(let code, _) = error else {
            self = .other
            return
        }
        self =
            switch code {
            case .wrongPassphrase: .wrongMaster
            case .tooManyAttempts: .tooManyAttempts
            case .conflict: .conflict
            case .keysMismatch: .keysMismatch
            case .io, .permissionDenied: .storage
            case .notFound: .gone
            default: .other
            }
    }

    var message: LocalizedStringResource {
        switch self {
        case .emptyMaster: "Enter a master password."
        case .mismatch: "The passwords don’t match."
        case .wrongMaster: "Wrong master password."
        case .emptyRecoveryKey: "Enter the recovery key."
        case .wrongRecoveryKey: "This recovery key doesn’t open the vault."
        case .tooManyAttempts: "Too many wrong attempts. Wait a few seconds, then try again."
        case .conflict: "The vault changed meanwhile, so this wasn’t saved. Try again."
        case .keysMismatch: "This vault’s files don’t go together. Open it with your recovery key."
        case .storage: "Couldn’t write to the iPhone’s storage. Free up some space and try again."
        case .emptyTitle: "Enter a title."
        case .badOtp: "This doesn’t look like a 2FA secret. Paste the otpauth:// link or the setup key."
        case .gone: "This entry is gone."
        case .noSuchPassword: "These settings can’t make a password."
        case .faceFailed(let name): "\(name) didn’t work. Try again."
        case .faceLockedOut(let name):
            "Too many tries with \(name). Unlock the iPhone with its passcode, then try again."
        case .other: "Something went wrong. Try again."
        }
    }
}
