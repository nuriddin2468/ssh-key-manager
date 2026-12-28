import Foundation

/// A moment by two clocks: the one the user sees, and one that only a restart
/// sets back.
struct Moment: Codable, Equatable, Sendable {
    /// Seconds since 1970.
    var wall: TimeInterval
    /// Seconds since the iPhone started, asleep or not.
    var uptime: TimeInterval

    static func now() -> Moment {
        Moment(
            wall: Date.now.timeIntervalSince1970,
            uptime: TimeInterval(clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)) / 1_000_000_000
        )
    }

    enum Gap: Equatable {
        case short, restart, week
    }

    /// What lies between this moment and a later one. Both clocks go on alike
    /// until a restart. A clock the user moved looks like one too: asking for
    /// the master password once too often does no harm.
    func gap(to later: Moment) -> Gap {
        let passed = later.uptime - uptime
        let drift = abs(later.wall - wall - passed)
        if passed < 0 || drift > 300 { return .restart }
        return passed < 7 * 24 * 3600 ? .short : .week
    }
}

/// What the app remembers of Face ID beside the vault. No secret: the slot's
/// key is in the Keychain.
struct UnlockRecord: Codable, Equatable {
    /// The vault's slot whose key the Keychain has.
    struct Link: Codable, Equatable {
        /// `VaultInfo.vaultId`: another one means other key slots.
        var vault: String
        var slot: String
        var enrolment: Data?
    }

    enum Off: String, Codable {
        /// A face or finger was set up or removed.
        case changed
        /// The key or the slot is gone for another reason.
        case gone
    }

    var link: Link?
    /// Why Face ID turned itself off, until the master password opens the vault.
    var off: Off?
    /// The user answered the offer to turn it on.
    var answered: Bool?
    /// When the master password last opened the vault.
    var master: Moment?
}

/// Whether Face ID or Touch ID opens the vault now.
enum UnlockStatus: Equatable {
    case off
    case ready
    /// On, but the master password comes first.
    case afterRestart, weekly
    /// It turned itself off (`UnlockRecord.Off`).
    case changed, gone
}

extension UnlockRecord {
    /// The slot of this vault, if Face ID is on for it.
    func link(of vault: String?) -> Link? {
        link.flatMap { $0.vault == vault ? $0 : nil }
    }

    func status(of vault: String?, _ biometry: Biometry?, _ now: Moment) -> UnlockStatus {
        guard link(of: vault) != nil else {
            switch off {
            case .changed: return .changed
            case .gone: return .gone
            case nil: return .off
            }
        }
        guard biometry?.state == .ready else { return .off }
        switch master?.gap(to: now) {
        case .short: return .ready
        case .week: return .weekly
        case .restart, nil: return .afterRestart
        }
    }
}

/// Where the record is kept: in the app's folder, under its protection.
struct UnlockFile {
    let url: URL

    /// Throws when the file is there and can't be read now, so that nobody
    /// takes that for "off" and writes over it.
    func load() throws -> UnlockRecord {
        let data: Data
        do {
            data = try Data(contentsOf: url)
        } catch CocoaError.fileReadNoSuchFile {
            return UnlockRecord()
        }
        return (try? JSONDecoder().decode(UnlockRecord.self, from: data)) ?? UnlockRecord()
    }

    func save(_ record: UnlockRecord) throws {
        try JSONEncoder().encode(record).write(to: url, options: [.atomic, .completeFileProtection])
    }
}
