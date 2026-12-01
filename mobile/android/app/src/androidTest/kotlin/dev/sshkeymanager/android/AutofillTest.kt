package dev.sshkeymanager.android

import android.content.Intent
import android.os.ParcelFileDescriptor
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.UiObject2
import androidx.test.uiautomator.Until
import dev.sshkeymanager.android.autofill.Requesters
import dev.sshkeymanager.android.autofill.VaultAutofillService
import dev.sshkeymanager.android.core.LoginInput
import java.io.File
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Autofill end to end, with the app as the phone's autofill service and the
 * `:otherapp` module's login form as the other app, installed on its own as a
 * real app is (Gradle installs it before these tests): the dropdown, the
 * first-fill question, unlocking, search, an app that claims a web page, an
 * app signed by someone else, and one with a browser's package name.
 *
 * The form's password field shows its text, so what was filled can be read.
 * The service offers no suggestions to the keyboard here: the keyboard's
 * strip can't be read by UiAutomator, the dropdown can.
 */
@RunWith(AndroidJUnit4::class)
class AutofillTest {
    @get:Rule val fresh = FreshApp()

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val device = UiDevice.getInstance(instrumentation)
    private val app get() = fresh.app
    private var previousService = ""

    private fun string(id: Int, vararg args: Any) = app.getString(id, *args)

    private fun shell(command: String): String =
        ParcelFileDescriptor.AutoCloseInputStream(instrumentation.uiAutomation.executeShellCommand(command)).bufferedReader().use { it.readText() }

    @Before
    fun setUp() {
        previousService = shell("settings get secure autofill_service").trim()
        shell("settings put secure autofill_service $SERVICE")
        VaultAutofillService.inlineSuggestions = false
        runBlocking {
            app.graph.phoneVault.receiveTestVault(app.cacheDir.path)
            app.graph.session.load()
            app.graph.session.setMasterPassword(MASTER)
            app.graph.session.change {
                addLogin(LoginInput(title = FORM_LOGIN, username = "tester", url = "androidapp://$FORM_PACKAGE", password = "test-secret"))
            }
        }
    }

    @After
    fun tearDown() {
        device.pressHome()
        VaultAutofillService.inlineSuggestions = true
        shell(if (previousService == "null" || previousService.isEmpty()) "settings delete secure autofill_service" else "settings put secure autofill_service $previousService")
    }

    private fun openForm(webDomain: String? = null, packageName: String = FORM_PACKAGE) {
        // A form opened before goes first, so the one found is the new one.
        device.pressHome()
        device.wait(Until.gone(By.res(packageName, "login_username")), TIMEOUT)
        val intent =
            Intent()
                .setClassName(packageName, FORM_ACTIVITY)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK)
                .putExtra("web_domain", webDomain)
        instrumentation.context.startActivity(intent)
        val username = device.wait(Until.findObject(By.res(packageName, "login_username")), TIMEOUT)
        assertNotNull("$packageName isn't installed: run the tests through Gradle, which installs :otherapp", username)
        username.click()
    }

    /**
     * The suggestion `text` under the user name field. A form that was just
     * installed can take Android longer than it waits to describe its
     * screen, and no request reaches the service: focus the field again
     * then, as a user would.
     */
    private fun suggestion(text: String, packageName: String = FORM_PACKAGE): UiObject2 =
        device.wait(Until.findObject(By.text(text)), TIMEOUT / 2) ?: run {
            field("login_password", packageName).click()
            field("login_username", packageName).click()
            waitFor(text)
        }

    private fun waitFor(text: String): UiObject2 = checkNotNull(device.wait(Until.findObject(By.text(text)), TIMEOUT)) { "no \"$text\" on screen" }

    private fun field(name: String, packageName: String = FORM_PACKAGE): UiObject2 = device.findObject(By.res(packageName, name))

    private fun assertFilled(username: String, password: String) {
        device.wait(Until.hasObject(By.res(FORM_PACKAGE, "login_username").text(username)), TIMEOUT)
        assertEquals(username, field("login_username").text)
        assertEquals(password, field("login_password").text)
    }

    @Test
    fun theFirstFillIntoAnAppAsksThenTheNextFillsAtOnce() {
        openForm()
        // The dropdown shows the login's title and user name, nothing else of it.
        suggestion(FORM_LOGIN).click()
        waitFor(string(R.string.autofill_confirm_app_title, FORM_LOGIN, FORM_LABEL))
        waitFor(string(R.string.autofill_fill)).click()
        assertFilled("tester", "test-secret")

        openForm()
        suggestion(FORM_LOGIN).click()
        assertFilled("tester", "test-secret")
        assertFalse(device.hasObject(By.text(string(R.string.autofill_fill))))
    }

    @Test
    fun aLockedVaultOffersToUnlockThenFills() {
        runBlocking { app.graph.session.lock().join() }
        openForm()
        assertFalse(device.hasObject(By.text(FORM_LOGIN)))
        suggestion(string(R.string.autofill_locked_title)).click()
        // The app's own lock screen.
        waitFor(string(R.string.unlock_title))
        device.findObject(By.clazz("android.widget.EditText")).text = MASTER
        waitFor(string(R.string.unlock_action)).click()
        // The one login for this app: asked about, as its first fill here.
        waitFor(string(R.string.autofill_fill)).click()
        assertFilled("tester", "test-secret")
    }

    @Test
    fun anAppClaimingAWebPageGetsNothingForIt() {
        // The test vault has a GitHub login; this app is no browser.
        openForm(webDomain = "github.com")
        suggestion(string(R.string.autofill_search_title))
        assertFalse(device.hasObject(By.text("GitHub")))
    }

    @Test
    fun anAppWithABrowsersNameButAnotherCertificateGetsNothing() {
        // Cromite's package name, the debug key's certificate: Gradle installs
        // it only where no real Cromite is.
        val requesters = Requesters(app.packageManager)
        val fake = requesters.of(FAKE_BROWSER, null, null).signers
        assumeTrue("no fake $FAKE_BROWSER here", fake.isNotEmpty() && fake == requesters.of(app.packageName, null, null).signers)
        openForm(webDomain = "github.com", packageName = FAKE_BROWSER)
        suggestion(string(R.string.autofill_refused_title), FAKE_BROWSER).click()
        waitFor(string(R.string.autofill_refused_fake_browser, FORM_LABEL, FAKE_BROWSER))
        assertFalse(device.hasObject(By.text("GitHub")))
        waitFor(string(R.string.action_close)).click()
        assertEquals("", field("login_password", FAKE_BROWSER).text.orEmpty().takeUnless { it == "Password" }.orEmpty())
    }

    @Test
    fun noMatchMeansSearchInsideTheApp() {
        openForm()
        suggestion(string(R.string.autofill_search_title)).click()
        waitFor(string(R.string.autofill_pick_title))
        device.findObject(By.clazz("android.widget.EditText")).text = "Mail"
        // The list filters as the query changes: tap once it has.
        device.wait(Until.gone(By.text("GitHub")), TIMEOUT)
        device.waitForIdle()
        waitFor("me@example.com").click()
        waitFor(string(R.string.autofill_fill)).click()
        device.wait(Until.hasObject(By.res(FORM_PACKAGE, "login_username").text("me@example.com")), TIMEOUT)
        assertEquals("me@example.com", field("login_username").text)
        assertFalse(field("login_password").text.isNullOrEmpty())
    }

    @Test
    fun anAppSignedBySomeoneElseIsRefused() {
        // As if the user had allowed an app with this package signed by another key.
        val id = runBlocking { app.graph.session.read { logins() }.first { it.title == FORM_LOGIN }.id }
        File(AppGraph.vaultFolder(app), "autofill-apps.json").writeText(
            """{"version":1,"apps":{"$FORM_PACKAGE":{"certificates":["${"0".repeat(64)}"],"logins":["$id"],"since":1}}}""",
        )
        openForm()
        suggestion(string(R.string.autofill_refused_title)).click()
        waitFor(string(R.string.autofill_refused_dialog_title))
        waitFor(string(R.string.action_close)).click()
        assertFalse(device.hasObject(By.text(FORM_LOGIN)))
        assertEquals("", field("login_password").text.orEmpty().takeUnless { it == "Password" }.orEmpty())
    }

    private companion object {
        const val MASTER = "phone master password"
        const val SERVICE = "dev.sshkeymanager.android/.autofill.VaultAutofillService"
        const val FORM_PACKAGE = "dev.sshkeymanager.otherapp"
        const val FAKE_BROWSER = "org.cromite.cromite"
        const val FORM_ACTIVITY = "dev.sshkeymanager.otherapp.LoginFormActivity"
        const val FORM_LABEL = "Login form"
        const val FORM_LOGIN = "Login form account"
        // A debug build on a cold emulator can take 15 s to show an activity the first time.
        const val TIMEOUT = 45_000L
    }
}
