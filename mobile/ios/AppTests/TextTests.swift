import Foundation
import Testing

@testable import SSHKeyManager

/// Every text of the app exists in Russian and Uzbek too. English is the key
/// itself.
struct TextTests {
    /// The parts of a String Catalog these tests read.
    private struct Catalog: Decodable {
        struct Entry: Decodable { var extractionState: String?; var localizations: [String: Localization]? }
        struct Localization: Decodable { var stringUnit: Unit? }
        struct Unit: Decodable { var state: String; var value: String }
        var strings: [String: Entry]
    }

    /// From the sources: what is built leaves out a text with no translation.
    private func catalog() throws -> Catalog {
        let app = URL(filePath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        let data = try Data(contentsOf: app.appending(path: "App/Localizable.xcstrings"))
        return try JSONDecoder().decode(Catalog.self, from: data)
    }

    @Test(arguments: ["ru", "uz"])
    func everyTextIsTranslated(language: String) throws {
        let strings = try catalog().strings
        #expect(!strings.isEmpty)
        for (key, entry) in strings {
            let unit = entry.localizations?[language]?.stringUnit
            #expect(unit?.state == "translated" && unit?.value.isEmpty == false, "\(key)")
            #expect(entry.extractionState != "stale", "\(key) isn't used any more")
        }
    }

    @Test(arguments: ["ru", "uz"])
    func everyErrorIsInTheApp(language: String) throws {
        let path = try #require(Bundle.main.path(forResource: language, ofType: "lproj"))
        let strings = try #require(Bundle(path: path)?.url(forResource: "Localizable", withExtension: "strings"))
        let translated = try #require(NSDictionary(contentsOf: strings) as? [String: String])
        for problem in [
            Problem.emptyMaster, .mismatch, .wrongMaster, .tooManyAttempts, .conflict, .keysMismatch, .storage, .other,
        ] {
            #expect(translated[problem.message.key] != nil, "\(problem.message.key)")
        }
    }
}
