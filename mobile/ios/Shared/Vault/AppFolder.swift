import Darwin
import Foundation

/// Where the app keeps what is private to it: the vault, what goes with this
/// iPhone's device key, and the hosts it carries, each in a folder of its own.
/// None of it goes to a backup, in iCloud or on a computer, and none can be
/// read while the iPhone is locked. The AutoFill extension reads there too, and
/// writes nothing: what it reads the app may be writing at that moment, or
/// putting another folder in its place.
struct AppFolder {
    enum Name: String {
        /// The vault this iPhone has.
        case current = "private"
        /// One that is still to take its place, or the one whose place it took.
        case next
    }

    let url: URL
    /// It wasn't there: the app starts for the first time, or again after it
    /// was deleted.
    let isNew: Bool

    var vault: URL { url.appending(path: "vault", directoryHint: .isDirectory) }
    var unlock: UnlockFile { UnlockFile(url: url.appending(path: "unlock.json")) }

    /// Makes the folder if it isn't there, and sets both rules on it each
    /// time: what the core makes inside takes the folder's protection, and
    /// what is inside an excluded folder is excluded with it.
    init(in parent: URL, _ name: Name = .current) throws {
        var folder = Self.url(in: parent, name)
        let protection: [FileAttributeKey: Any] = [.protectionKey: FileProtectionType.complete]
        let files = FileManager.default
        isNew = !files.fileExists(atPath: folder.path)
        try files.createDirectory(at: folder, withIntermediateDirectories: true, attributes: protection)
        try files.setAttributes(protection, ofItemAtPath: folder.path)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try folder.setResourceValues(values)
        url = folder
    }

    /// The folder of the vault this iPhone has, there or not, for someone who
    /// only reads.
    init(readIn parent: URL) {
        url = Self.url(in: parent, .current)
        isNew = false
    }

    static func url(in parent: URL, _ name: Name) -> URL {
        parent.appending(path: name.rawValue, directoryHint: .isDirectory)
    }

    /// Gives each of the two folders the other's name, in one step: whenever
    /// the app ends, both are whole. It is on the disk when this returns, so
    /// nothing that is deleted next goes before it.
    static func swap(in parent: URL) throws {
        let (current, next) = (url(in: parent, .current).path, url(in: parent, .next).path)
        guard renamex_np(next, current, UInt32(RENAME_SWAP)) == 0 else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        let folder = open(parent.path, O_RDONLY)
        guard folder >= 0 else { return }
        _ = fcntl(folder, F_FULLFSYNC)
        close(folder)
    }
}
