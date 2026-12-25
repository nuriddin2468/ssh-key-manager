import XCTest

/// The app as a person uses it, with the real core: a made-up vault gets a
/// master password, is locked, refuses a wrong password and opens with the
/// right one, also after the app starts again.
final class VaultFlowTests: XCTestCase {
    private let master = "orbit velvet cactus 93"

    @MainActor
    func testAVaultIsMadeLockedAndOpened() throws {
        let app = openTestVault()

        app.buttons["Lock"].tap()
        XCTAssertTrue(app.staticTexts["The vault is locked"].waitForExistence(timeout: 5))
        XCTAssertFalse(gitHub(in: app).exists)

        unlock(app, with: "not this one")
        XCTAssertTrue(app.staticTexts["Wrong master password."].waitForExistence(timeout: 20))
        unlock(app, with: master)
        XCTAssertTrue(gitHub(in: app).waitForExistence(timeout: 20))

        // Leaving the screen locks it.
        XCUIDevice.shared.press(.home)
        app.activate()
        XCTAssertTrue(app.staticTexts["The vault is locked"].waitForExistence(timeout: 5))

        app.terminate()
        app.launch()
        unlock(app, with: master)
        XCTAssertTrue(gitHub(in: app).waitForExistence(timeout: 20))
    }

    /// A vault made here: its recovery key is put off, shown again, saved, and
    /// opens the vault with a new master password.
    @MainActor
    func testAVaultOfItsOwnOpensWithItsRecoveryKey() throws {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launchArguments = ["-AppleLanguages", "(en)", "-test-folder", UUID().uuidString, "-lock-after", "900"]
        app.launch()

        let create = app.buttons["Create a vault here"]
        XCTAssertTrue(create.waitForExistence(timeout: 10))
        create.tap()
        type(master, into: app.secureTextFields["Master password"])
        type(master + "\n", into: app.secureTextFields["Repeat master password"])
        XCTAssertTrue(app.staticTexts["Save your recovery key"].waitForExistence(timeout: 20))
        XCTAssertFalse(app.buttons["Continue"].isEnabled)

        app.buttons["Later"].tap()
        XCTAssertTrue(app.staticTexts["No passwords yet"].waitForExistence(timeout: 5))
        app.buttons["Show key"].tap()
        // Read out one character after another.
        let shown = app.staticTexts.matching(NSPredicate(format: "label MATCHES %@", "(\\w( \\w){3}(, )?){13}")).firstMatch
        XCTAssertTrue(shown.waitForExistence(timeout: 5))
        let key = shown.label.replacingOccurrences(of: " ", with: "").replacingOccurrences(of: ",", with: "-")
        // The switch itself, at the end of its row.
        app.switches["I’ve saved my recovery key"].firstMatch
            .coordinate(withNormalizedOffset: CGVector(dx: 0.93, dy: 0.5)).tap()
        app.buttons["Continue"].tap()
        XCTAssertTrue(app.staticTexts["No passwords yet"].waitForExistence(timeout: 5))
        XCTAssertFalse(app.buttons["Show key"].exists)

        app.buttons["Lock"].tap()
        let forgot = app.buttons["Forgot it? Use the recovery key"]
        XCTAssertTrue(forgot.waitForExistence(timeout: 5))
        forgot.tap()
        // It grows with its text: iOS may call it a text view.
        let kinds = [XCUIElement.ElementType.textView, .textField].map(\.rawValue)
        let field = NSPredicate(format: "label == %@ AND elementType IN %@", "Recovery key", kinds)
        type(key + "\n", into: app.descendants(matching: .any).matching(field).firstMatch)
        type("another " + master, into: app.secureTextFields["New master password"])
        type("another " + master + "\n", into: app.secureTextFields["Repeat new master password"])
        XCTAssertTrue(app.staticTexts["No passwords yet"].waitForExistence(timeout: 20))
        XCTAssertFalse(app.buttons["Show key"].exists)

        app.buttons["Lock"].tap()
        unlock(app, with: "another " + master)
        XCTAssertTrue(app.staticTexts["No passwords yet"].waitForExistence(timeout: 20))
    }

    /// An entry of its own: added with a generated password, kept through a
    /// lock before it was saved, and moved to the recycle bin and back.
    @MainActor
    func testAnEntryIsAddedAndRestored() throws {
        let app = openTestVault()
        app.buttons["Add entry"].tap()
        XCTAssertTrue(app.buttons["Save"].waitForExistence(timeout: 5))
        app.buttons["Save"].firstMatch.tap()
        XCTAssertTrue(app.staticTexts["Enter a title."].waitForExistence(timeout: 5))
        type("Forge", into: app.textFields["Title"])
        app.buttons["Generate password"].tap()

        let length = app.descendants(matching: .any).matching(NSPredicate(format: "label == %@", "Length")).firstMatch
        XCTAssertTrue(length.waitForExistence(timeout: 5))
        // Said as a number of characters, not as a part of the slider.
        XCTAssertEqual(length.value as? String, "20")
        app.buttons["Use this password"].tap()

        // What was typed waits for the vault to open again.
        XCUIDevice.shared.press(.home)
        app.activate()
        XCTAssertTrue(app.staticTexts["The vault is locked"].waitForExistence(timeout: 5))
        XCTAssertFalse(app.textFields["Title"].exists)
        unlock(app, with: master)
        XCTAssertTrue(app.textFields["Title"].waitForExistence(timeout: 20))
        XCTAssertEqual(app.textFields["Title"].value as? String, "Forge")
        app.buttons["Save"].firstMatch.tap()

        // Saved, it is on the screen.
        let trash = app.buttons["Move to recycle bin"]
        XCTAssertTrue(trash.waitForExistence(timeout: 10))
        XCTAssertTrue(app.staticTexts["Forge"].exists)
        let row = trash.frame
        trash.tap()
        // The question's button says the same as the one under it.
        let question = app.staticTexts["You can restore it from the recycle bin."]
        XCTAssertTrue(question.waitForExistence(timeout: 5))
        let buttons = app.buttons.matching(NSPredicate(format: "label == %@", "Move to recycle bin"))
        try XCTUnwrap(buttons.allElementsBoundByIndex.first { $0.frame != row && $0.isHittable }).tap()
        XCTAssertTrue(app.buttons["Restore"].waitForExistence(timeout: 10))
        app.buttons["Restore"].tap()
        XCTAssertTrue(app.buttons["Edit"].waitForExistence(timeout: 10))
    }

    /// Left alone on the screen, the vault locks after the time in Settings.
    @MainActor
    func testItLocksItselfWhenLeftAlone() throws {
        let app = openTestVault()
        app.terminate()
        app.launchArguments[app.launchArguments.count - 1] = "30"
        app.launch()
        unlock(app, with: master)
        XCTAssertTrue(gitHub(in: app).waitForExistence(timeout: 20))

        app.buttons["More options"].tap()
        app.buttons["Settings"].tap()
        let time = app.descendants(matching: .any).matching(NSPredicate(format: "label BEGINSWITH %@", "Lock after"))
        XCTAssertTrue(time.firstMatch.waitForExistence(timeout: 5))
        XCTAssertTrue(app.staticTexts["The vault is locked"].waitForExistence(timeout: 60))
    }

    /// The way to a computer's vault, up to a code that isn't one. The computer
    /// itself has no part here.
    @MainActor
    func testOnlyAComputersCodeIsTaken() {
        let app = XCUIApplication()
        app.launchArguments = [
            "-AppleLanguages", "(en)", "-test-folder", UUID().uuidString, "-test-code", "https://example.com",
        ]
        app.launch()

        let get = app.buttons["Get it from my computer"]
        XCTAssertTrue(get.waitForExistence(timeout: 10))
        get.tap()
        XCTAssertTrue(app.staticTexts["Add this iPhone to your devices"].waitForExistence(timeout: 5))
        app.buttons["Scan the code"].tap()
        let wrong = "That isn’t a code from “Add a phone”, or your computer is on another network."
        XCTAssertTrue(app.staticTexts[wrong].waitForExistence(timeout: 10))
        app.navigationBars.buttons.firstMatch.tap()
        XCTAssertTrue(app.buttons["Create a vault here"].waitForExistence(timeout: 5))
    }

    /// Before a computer's vault replaces the one here: what goes, and the
    /// user's yes. Whoever goes back has it still.
    @MainActor
    func testTheVaultStaysUntilAnotherReplacesIt() {
        let app = openTestVault()
        app.buttons["More options"].tap()
        app.buttons["Settings"].tap()
        let replace = app.buttons["Replace with a computer’s vault"]
        XCTAssertTrue(replace.waitForExistence(timeout: 5))
        replace.tap()
        let only = app.staticTexts.matching(NSPredicate(format: "label BEGINSWITH %@", "Only on this iPhone: "))
        XCTAssertTrue(only.firstMatch.waitForExistence(timeout: 10))
        XCTAssertTrue(app.staticTexts["GitHub"].exists)

        type("not this one\n", into: app.secureTextFields["Master password"])
        XCTAssertTrue(app.staticTexts["Wrong master password."].waitForExistence(timeout: 20))
        type(master + "\n", into: app.secureTextFields["Master password"])
        XCTAssertTrue(app.staticTexts["Add this iPhone to your devices"].waitForExistence(timeout: 20))
        app.buttons["Cancel"].tap()
        XCTAssertTrue(replace.waitForExistence(timeout: 5))
        app.navigationBars.buttons.firstMatch.tap()
        XCTAssertTrue(gitHub(in: app).waitForExistence(timeout: 5))
    }

    /// The app with a made-up vault of its own, open. A slow machine must not
    /// find it locked between two steps.
    @MainActor
    private func openTestVault() -> XCUIApplication {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launchArguments = ["-AppleLanguages", "(en)", "-test-folder", UUID().uuidString, "-lock-after", "900"]
        app.launch()

        app.buttons["Load a test vault"].tap()
        XCTAssertTrue(app.staticTexts["A test vault"].waitForExistence(timeout: 10))
        app.buttons["Set a master password"].tap()
        type(master, into: app.secureTextFields["Master password"])
        type(master, into: app.secureTextFields["Repeat master password"])
        app.buttons["Set password and open"].tap()
        XCTAssertTrue(gitHub(in: app).waitForExistence(timeout: 20))
        return app
    }

    /// A login of the made-up vault. Its row is read out as one text, with the
    /// user name and the badge.
    @MainActor
    private func gitHub(in app: XCUIApplication) -> XCUIElement {
        app.buttons.matching(NSPredicate(format: "label BEGINSWITH %@", "GitHub,")).firstMatch
    }

    @MainActor
    private func unlock(_ app: XCUIApplication, with password: String) {
        type(password, into: app.secureTextFields["Master password"])
        app.buttons["Unlock"].tap()
    }

    @MainActor
    private func type(_ text: String, into field: XCUIElement) {
        XCTAssertTrue(field.waitForExistence(timeout: 10))
        field.tap()
        field.typeText(text)
    }
}
