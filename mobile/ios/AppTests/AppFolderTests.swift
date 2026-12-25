import Foundation
import Testing

@testable import SSHKeyManager

struct AppFolderTests {
    @Test func theFolderStaysOutOfBackups() throws {
        let parent = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: parent) }

        let folder = try AppFolder(in: parent)
        #expect(folder.isNew)
        #expect(try folder.url.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup == true)

        // The next start sets it again, and keeps what is there.
        let file = folder.url.appending(path: "kept")
        try Data("x".utf8).write(to: file)
        #expect(try !AppFolder(in: parent).isNew)
        #expect(FileManager.default.fileExists(atPath: file.path))
    }

    @Test func aFolderThatCantBeMadeIsAnError() throws {
        let file = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: file) }
        try Data().write(to: file)
        #expect(throws: (any Error).self) { try AppFolder(in: file) }
    }
}
