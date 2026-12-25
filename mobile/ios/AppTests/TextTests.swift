import Foundation
import Testing

@testable import SSHKeyManager

/// Every text of the app exists in Russian and Uzbek too. English is the key
/// itself.
struct TextTests {
    /// The parts of a String Catalog these tests read.
    private struct Catalog: Decodable {
        struct Entry: Decodable { var extractionState: String?; var localizations: [String: Localization]? }
        struct Localization: Decodable {
            var stringUnit: Unit?
            var variations: Variations?
            /// The text, or its plural forms.
            var units: [Unit] { stringUnit.map { [$0] } ?? variations?.plural?.values.compactMap(\.stringUnit) ?? [] }
        }
        struct Variations: Decodable { var plural: [String: Form]? }
        struct Form: Decodable { var stringUnit: Unit? }
        struct Unit: Decodable { var state: String; var value: String }
        var strings: [String: Entry]
    }

    /// From the sources: what is built leaves out a text with no translation.
    private func catalog(_ name: String = "Localizable") throws -> Catalog {
        let app = URL(filePath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        let data = try Data(contentsOf: app.appending(path: "App/\(name).xcstrings"))
        return try JSONDecoder().decode(Catalog.self, from: data)
    }

    @Test(arguments: ["ru", "uz"])
    func everyTextIsTranslated(language: String) throws {
        let strings = try catalog().strings
        #expect(!strings.isEmpty)
        for (key, entry) in strings {
            let units = entry.localizations?[language]?.units ?? []
            #expect(!units.isEmpty, "\(key)")
            #expect(units.allSatisfy { $0.state == "translated" && !$0.value.isEmpty }, "\(key)")
            // Each takes what the English one does.
            let takes = { (text: String) in text.matches(of: /%(@|lld)/).map(\.0) }
            #expect(units.allSatisfy { takes($0.value) == takes(key) }, "\(key)")
            #expect(entry.extractionState != "stale", "\(key) isn't used any more")
        }
    }

    @Test(arguments: ["ru", "uz"])
    func everyErrorIsInTheApp(language: String) throws {
        let path = try #require(Bundle.main.path(forResource: language, ofType: "lproj"))
        let strings = try #require(Bundle(path: path)?.url(forResource: "Localizable", withExtension: "strings"))
        let translated = try #require(NSDictionary(contentsOf: strings) as? [String: String])
        for problem in [
            Problem.emptyMaster, .mismatch, .wrongMaster, .emptyRecoveryKey, .wrongRecoveryKey, .tooManyAttempts, .conflict, .keysMismatch, .storage, .emptyTitle, .badOtp,
            .gone, .noSuchPassword, .faceFailed(""), .faceLockedOut(""), .other,
        ] {
            #expect(translated[problem.message.key] != nil, "\(problem.message.key)")
        }
        for choice in LockAfter.allCases { #expect(translated[choice.label.key] != nil, "\(choice.label.key)") }
    }

    /// iOS asks it once, and ends an app that has no words for it.
    @Test func whyFaceIDIsUsedIsSaid() throws {
        let key = "NSFaceIDUsageDescription"
        #expect(Bundle.main.object(forInfoDictionaryKey: key) != nil)
        let words = try #require(try catalog("InfoPlist").strings[key]?.localizations)
        #expect(Set(words.keys) == ["en", "ru", "uz"])
    }
}
