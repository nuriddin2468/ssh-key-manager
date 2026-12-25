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

    /// The app with a made-up vault of its own, open. A slow machine must not
    /// find it locked between two steps.
    @MainActor
    private func openTestVault() -> XCUIApplication {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launchArguments = ["-AppleLanguages", "(en)", "-test-folder", UUID().uuidString, "-lock-after", "900"]
        app.launch()

        app.buttons["Load a test vault"].tap()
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
