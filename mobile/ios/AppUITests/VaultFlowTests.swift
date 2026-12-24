import XCTest

/// The app as a person uses it, with the real core: a made-up vault gets a
/// master password, is locked, refuses a wrong password and opens with the
/// right one, also after the app starts again.
final class VaultFlowTests: XCTestCase {
    private let master = "orbit velvet cactus 93"

    @MainActor
    func testAVaultIsMadeLockedAndOpened() throws {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launchArguments = ["-AppleLanguages", "(en)", "-test-folder", UUID().uuidString]
        app.launch()

        app.buttons["Load a test vault"].tap()
        type(master, into: app.secureTextFields["Master password"])
        type(master, into: app.secureTextFields["Repeat master password"])
        app.buttons["Set password and open"].tap()
        XCTAssertTrue(gitHub(in: app).waitForExistence(timeout: 20))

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

    /// A login of the made-up vault. Its row is read out as one text, with the
    /// user name.
    @MainActor
    private func gitHub(in app: XCUIApplication) -> XCUIElement {
        app.staticTexts.matching(NSPredicate(format: "label BEGINSWITH %@", "GitHub,")).firstMatch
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
