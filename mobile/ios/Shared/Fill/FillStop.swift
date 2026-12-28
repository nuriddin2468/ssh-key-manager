import Foundation

/// Why AutoFill can't fill, and what the user can do about it.
enum FillStop: Error, Equatable {
    /// The app has no vault that opens.
    case noVault
    /// Face ID, the only way in here: off in the app, not set up in iOS, or not
    /// allowed to the app.
    case faceOff(Biometry.Kind)
    case faceNotSetUp(Biometry.Kind)
    case faceDenied(Biometry.Kind)
    /// The master password comes first, which only the app takes.
    case afterRestart(Biometry.Kind)
    case weekly(Biometry.Kind)
    /// Face ID turned itself off.
    case changed(Biometry.Kind)
    case gone(Biometry.Kind)
    /// iOS would end the extension.
    case tooLarge
    /// An `https` login for an `http` page, on this host.
    case insecure(String)
    /// The login has neither a user name nor a password.
    case nothingInIt
    case failed(Problem)

    /// What stands in the way of a vault that isn't `ready`.
    init(_ status: UnlockStatus, _ biometry: Biometry?) {
        let kind = biometry?.kind ?? .face
        self =
            switch status {
            case .afterRestart: .afterRestart(kind)
            case .weekly: .weekly(kind)
            case .changed: .changed(kind)
            case .gone: .gone(kind)
            case .off, .ready:
                switch biometry?.state {
                case .denied: .faceDenied(kind)
                case .notSetUp, nil: .faceNotSetUp(kind)
                case .ready: .faceOff(kind)
                }
            }
    }

    /// Whether trying again may do.
    var passes: Bool { if case .failed = self { true } else { false } }

    /// What to do, where there is something to do.
    var title: LocalizedStringResource {
        switch self {
        case .noVault: "Nothing to fill yet"
        case .faceOff(let kind), .changed(let kind), .gone(let kind): "Turn on \(kind.name) in SSH Key Manager"
        case .faceNotSetUp(let kind): "Set up \(kind.name) on this iPhone"
        case .faceDenied(let kind): "Allow \(kind.name) for SSH Key Manager"
        case .afterRestart, .weekly: "Unlock SSH Key Manager first"
        case .tooLarge: "The vault is too large for AutoFill"
        case .insecure, .nothingInIt: "Login not filled"
        case .failed: "The vault can’t be opened"
        }
    }

    var text: LocalizedStringResource {
        switch self {
        case .noVault: "Open SSH Key Manager and set up the vault on this iPhone first."
        case .faceOff: "AutoFill needs it to open the vault. It’s in the app’s Settings."
        case .faceNotSetUp: "AutoFill needs it to open the vault. Then turn it on in SSH Key Manager."
        case .faceDenied: "AutoFill needs it to open the vault. It’s in the iPhone’s Settings."
        case .afterRestart(let kind): "After a restart, \(kind.name) needs your master password once."
        case .weekly(let kind): "Once a week, \(kind.name) needs your master password."
        case .changed(let kind): "\(kind.name) changed on this iPhone, so it no longer opens the vault."
        case .gone(let kind): "\(kind.name) no longer opens this vault."
        case .tooLarge: "Open SSH Key Manager and copy the password there."
        case .insecure(let host): "\(host) isn’t secure (http), and this login is saved for a secure site (https)."
        case .nothingInIt: "This login has no user name or password to fill."
        case .failed(let problem): problem.message
        }
    }
}
