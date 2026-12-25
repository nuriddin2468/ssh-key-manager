import Foundation
import SshkmCore
import Testing
import UIKit

@testable import SSHKeyManager

/// The generator and the clipboard.
@MainActor
struct PasswordToolTests {
    @Test func everyOptionMakesANewPassword() throws {
        let model = GeneratorModel()
        let first = try #require(model.password)
        #expect(first.count == 20 && model.score == 4)

        model.options.length = 8
        model.options.lowercase = false
        model.options.uppercase = false
        model.options.symbols = false
        let digits = try #require(model.password)
        #expect(digits.count == 8 && digits.allSatisfy(\.isNumber))
        #expect(model.score < 4)

        model.options.digits = false
        #expect(model.password == nil && model.problem == .noSuchPassword)
        model.options.digits = true
        #expect(model.password != nil && model.problem == nil)
    }

    @Test func aSecretLeavesTheClipboard() {
        let now = Date.now
        let secret = Clipboard.options(secret: true, now: now)
        #expect(secret[.localOnly] as? Bool == true)
        #expect(secret[.expirationDate] as? Date == now.addingTimeInterval(30))
        let plain = Clipboard.options(secret: false, now: now)
        #expect(plain[.localOnly] as? Bool == true)
        #expect(plain[.expirationDate] == nil)
    }

    @Test func whatIsCopiedIsText() {
        let pasteboard = UIPasteboard.withUniqueName()
        defer { UIPasteboard.remove(withName: pasteboard.name) }
        Clipboard.copy("me@example.com", secret: false, to: pasteboard)
        #expect(pasteboard.string == "me@example.com")
    }

    /// The notice names the seconds in its text.
    @Test func theNoticeSaysWhenTheClipboardClears() {
        #expect(Notice.copiedSecret("Password").text.contains("\(Clipboard.seconds)"))
    }
}
