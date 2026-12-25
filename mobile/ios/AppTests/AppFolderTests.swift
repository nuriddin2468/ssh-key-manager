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

    @Test func twoFoldersSwapNames() throws {
        let parent = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: parent) }
        let (current, next) = (try AppFolder(in: parent), try AppFolder(in: parent, .next))
        try Data("old".utf8).write(to: current.url.appending(path: "file"))
        try Data("new".utf8).write(to: next.url.appending(path: "file"))

        try AppFolder.swap(in: parent)
        #expect(try String(contentsOf: current.url.appending(path: "file"), encoding: .utf8) == "new")
        #expect(try String(contentsOf: next.url.appending(path: "file"), encoding: .utf8) == "old")
        for folder in [current, next] {
            let values = try URL(filePath: folder.url.path).resourceValues(forKeys: [.isExcludedFromBackupKey])
            #expect(values.isExcludedFromBackup == true)
        }

        try FileManager.default.removeItem(at: next.url)
        #expect(throws: POSIXError.self) { try AppFolder.swap(in: parent) }
        #expect(try String(contentsOf: current.url.appending(path: "file"), encoding: .utf8) == "new")
    }

    @Test func aFolderThatCantBeMadeIsAnError() throws {
        let file = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: file) }
        try Data().write(to: file)
        #expect(throws: (any Error).self) { try AppFolder(in: file) }
    }
}
