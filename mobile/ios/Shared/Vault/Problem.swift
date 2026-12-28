import Foundation
import SshkmCore

/// What to tell the user when something didn't work.
enum Problem: Equatable {
    case emptyMaster
    case mismatch
    case wrongMaster
    case emptyRecoveryKey
    case wrongRecoveryKey
    /// Neither does the one before a newer key, which a sync brought.
    case newerRecoveryKey
    case tooManyAttempts
    case conflict
    case keysMismatch
    case storage
    case emptyTitle
    case badOtp
    case gone
    case noSuchPassword
    /// A QR code that isn't a computer's, or is one of another network's.
    case notACode
    case newerCode
    /// Why the vault didn't come from the computer.
    case pairing(Failure)
    /// Why a sync didn't go through.
    case syncing(Failure)
    /// This iPhone's device key can't be read or made.
    case deviceKey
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
        case .newerRecoveryKey: "This key doesn’t open the vault. If it’s your new one, enter the one before it."
        case .tooManyAttempts: "Too many wrong attempts. Wait a few seconds, then try again."
        case .conflict: "The vault changed meanwhile, so this wasn’t saved. Try again."
        case .keysMismatch: "This vault’s files don’t go together. Open it with your recovery key."
        case .storage: "Couldn’t write to the iPhone’s storage. Free up some space and try again."
        case .emptyTitle: "Enter a title."
        case .badOtp: "This doesn’t look like a 2FA secret. Paste the otpauth:// link or the setup key."
        case .gone: "This entry is gone."
        case .noSuchPassword: "These settings can’t make a password."
        case .notACode: "That isn’t a code from “Add a phone”, or your computer is on another network."
        case .newerCode: "That code is from a newer version. Update this app, then scan it again."
        case .pairing(let reason): Self.message(reason)
        case .syncing(let reason): Self.syncMessage(reason)
        case .deviceKey: "Couldn’t read this iPhone’s device key. Restart the iPhone and try again."
        case .faceFailed(let name): "\(name) didn’t work. Try again."
        case .faceLockedOut(let name):
            "Too many tries with \(name). Unlock the iPhone with its passcode, then try again."
        case .other: "Something went wrong. Try again."
        }
    }

    private static func message(_ reason: Failure) -> LocalizedStringResource {
        switch reason {
        case .codeClosed: "This code was used or closed. Show a new one on your computer."
        case .notReached: "Your computer didn’t answer."
        case .wrongComputer:
            "Another device answered instead of that computer. Nothing was added. Show a new code and try again."
        case .declined: "You said the codes differ, so nothing was added."
        case .peerDeclined: "It was turned down on your computer."
        case .peerLeft: "Your computer stopped. Try again."
        case .timedOut: "Nobody answered in time. Try again."
        case .version, .unsupported:
            "The versions of SSH Key Manager on the iPhone and the computer don’t match. Update both."
        case .notSaved: "The vault couldn’t be kept on this iPhone. Try again."
        case .otherVault: "That computer has another vault, and two vaults are never merged."
        case .notOwn: "This iPhone or that computer was removed from your devices. Add the iPhone from one that’s still there."
        case .joinCode:
            "This is a new computer’s code. To add this iPhone, show the “Add a phone” code on a computer with your vault."
        // What only a sync or an iPhone with a vault meets.
        case .busy, .cancelled, .vaultLocked, .broken, .addCode, .lossAsked, .peerLossAsked, .oldRecoveryKey,
            .recoveryKeyUnsaved:
            "Something went wrong. Try again."
        }
    }

    private static func syncMessage(_ reason: Failure) -> LocalizedStringResource {
        switch reason {
        case .notReached: "Couldn’t reach that device. Check that its vault is unlocked and both are on the same Wi‑Fi."
        case .busy: "This iPhone is busy with another sync. Try again when it’s over."
        case .declined, .peerDeclined: "It was turned down on the other device."
        case .peerLeft: "The other device hung up. It may be busy, or this iPhone was removed on it. Check there, then try again."
        case .timedOut: "Nobody answered in time. Try again."
        case .vaultLocked: "The vault locked, so the sync stopped. Sync again."
        case .version, .unsupported: "The versions of SSH Key Manager don’t match. Update both devices."
        case .notSaved: "What came couldn’t be saved, so nothing changed here. Try again."
        case .otherVault: "That computer has another vault, and two vaults are never merged."
        case .notOwn: "This iPhone or that device is no longer one of yours."
        case .lossAsked: "One of your devices says another is lost. Answer about it first, then sync again."
        case .peerLossAsked: "It asks about a lost device. Answer there, then sync again."
        case .oldRecoveryKey: "It’s still on the old recovery key. Update the app on it."
        case .recoveryKeyUnsaved: "Save your recovery key first, then sync again."
        case .broken, .cancelled, .codeClosed, .wrongComputer, .joinCode, .addCode:
            "The connection broke. Try again."
        }
    }
}
