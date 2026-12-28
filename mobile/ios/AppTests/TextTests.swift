import Foundation
import SwiftUI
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
    private func catalog(_ name: String = "Localizable", in folder: String = "Shared") throws -> Catalog {
        let app = URL(filePath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        let data = try Data(contentsOf: app.appending(path: "\(folder)/\(name).xcstrings"))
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
            // Each takes what the English one does, in an order of its own
            // where it says so: "%2$@".
            let takes = { (text: String) in
                text.matches(of: /%(?:(\d+)\$)?(@|lld)/).enumerated()
                    .map { (Int($1.1 ?? "") ?? $0 + 1, $1.2) }
                    .sorted { $0.0 < $1.0 }
                    .map { "\($0) \($1)" }
            }
            #expect(units.allSatisfy { takes($0.value) == takes(key) }, "\(key)")
            #expect(entry.extractionState != "stale", "\(key) isn't used any more")
        }
    }

    /// A computer that isn't trusted yet names itself in one.
    @Test func aNameIsNoMarkdown() {
        let name = "[Laptop](https://example.com) **x**"
        let said = String(localized: "Synced with \(name)")
        #expect(said.contains(name))
        #expect(Text(plain: "Synced with \(name)") == Text(verbatim: said))
    }

    @Test(arguments: ["ru", "uz"])
    func everyErrorIsInTheApp(language: String) throws {
        let path = try #require(Bundle.main.path(forResource: language, ofType: "lproj"))
        let strings = try #require(Bundle(path: path)?.url(forResource: "Localizable", withExtension: "strings"))
        let translated = try #require(NSDictionary(contentsOf: strings) as? [String: String])
        for problem in [
            Problem.emptyMaster, .mismatch, .wrongMaster, .emptyRecoveryKey, .wrongRecoveryKey, .tooManyAttempts, .conflict, .keysMismatch, .storage, .emptyTitle, .badOtp,
            .gone, .noSuchPassword, .faceFailed(""), .faceLockedOut(""), .other, .notACode, .newerCode, .deviceKey,
            .pairing(.codeClosed), .pairing(.notReached), .pairing(.wrongComputer), .pairing(.declined),
            .pairing(.peerDeclined), .pairing(.peerLeft), .pairing(.timedOut), .pairing(.version), .pairing(.notSaved),
            .pairing(.otherVault), .pairing(.notOwn), .pairing(.joinCode), .pairing(.broken), .newerRecoveryKey,
            .syncing(.notReached), .syncing(.busy), .syncing(.peerDeclined), .syncing(.peerLeft), .syncing(.timedOut),
            .syncing(.vaultLocked), .syncing(.version), .syncing(.notSaved), .syncing(.otherVault), .syncing(.notOwn),
            .syncing(.lossAsked), .syncing(.peerLossAsked), .syncing(.oldRecoveryKey), .syncing(.recoveryKeyUnsaved),
            .syncing(.broken),
        ] {
            #expect(translated[problem.message.key] != nil, "\(problem.message.key)")
        }
        for stop in [
            FillStop.noVault, .faceOff(.face), .faceNotSetUp(.face), .faceDenied(.face), .afterRestart(.face),
            .weekly(.face), .changed(.face), .gone(.face), .tooLarge, .insecure(""), .nothingInIt, .failed(.storage),
        ] {
            #expect(translated[stop.title.key] != nil, "\(stop.title.key)")
            #expect(translated[stop.text.key] != nil, "\(stop.text.key)")
        }
        for choice in LockAfter.allCases { #expect(translated[choice.label.key] != nil, "\(choice.label.key)") }
    }

    /// iOS asks each once, and ends an app that has no words for it.
    @Test(arguments: ["NSFaceIDUsageDescription", "NSCameraUsageDescription", "NSLocalNetworkUsageDescription"])
    func whatTheAppAsksForIsExplained(key: String) throws {
        #expect(Bundle.main.object(forInfoDictionaryKey: key) != nil)
        let words = try #require(try catalog("InfoPlist", in: "App").strings[key]?.localizations)
        #expect(Set(words.keys) == ["en", "ru", "uz"])
    }

    /// The extension asks for a face too, in the same words.
    @Test func theExtensionExplainsFaceIDAsTheAppDoes() throws {
        let key = "NSFaceIDUsageDescription"
        let folder = try #require(Bundle.main.builtInPlugInsURL)
        let extensionBundle = try #require(Bundle(url: folder.appending(path: "AutoFill.appex")))
        #expect(extensionBundle.object(forInfoDictionaryKey: key) != nil)
        for name in ["SSHKMAppGroup", "CFBundleShortVersionString"] {
            let said = try #require(extensionBundle.object(forInfoDictionaryKey: name) as? String)
            #expect(said == Bundle.main.object(forInfoDictionaryKey: name) as? String)
        }
        let app = try catalog("InfoPlist", in: "App").strings[key]?.localizations?.mapValues(\.stringUnit?.value)
        let its = try catalog("InfoPlist", in: "AutoFill").strings[key]?.localizations?.mapValues(\.stringUnit?.value)
        #expect(app == its && app != nil)
    }
}
