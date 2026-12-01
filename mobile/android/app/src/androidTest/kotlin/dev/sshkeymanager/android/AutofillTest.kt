package dev.sshkeymanager.android

import android.content.Intent
import android.os.ParcelFileDescriptor
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.UiObject2
import androidx.test.uiautomator.Until
import dev.sshkeymanager.android.core.LoginInput
import java.io.File
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Autofill end to end, with the app as the phone's autofill service and the
 * test APK's login form (`LoginFormActivity`) as the other app: the dropdown,
 * the first-fill question, unlocking, search, an app that claims a web page,
 * and an app signed by someone else.
 *
 * The form's password field shows its text, so what was filled can be read.
 * The phone's keyboards are turned off for the test and back on after it: a
 * keyboard that takes inline suggestions would show them in its strip, which
 * UiAutomator can't read, instead of the dropdown.
 */
@RunWith(AndroidJUnit4::class)
class AutofillTest {
    @get:Rule val fresh = FreshApp()

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val device = UiDevice.getInstance(instrumentation)
    private val app get() = fresh.app
    private var previousService = ""
    private var previousKeyboard = ""
    private var keyboards = emptyList<String>()

    private fun string(id: Int, vararg args: Any) = app.getString(id, *args)

    private fun shell(command: String): String =
        ParcelFileDescriptor.AutoCloseInputStream(instrumentation.uiAutomation.executeShellCommand(command)).bufferedReader().use { it.readText() }

    @Before
    fun setUp() {
        previousService = shell("settings get secure autofill_service").trim()
        shell("settings put secure autofill_service $SERVICE")
        previousKeyboard = shell("settings get secure default_input_method").trim()
        keyboards = shell("ime list -s").lines().map(String::trim).filter(String::isNotEmpty)
        keyboards.forEach { shell("ime disable $it") }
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
        keyboards.forEach { shell("ime enable $it") }
        if (previousKeyboard.isNotEmpty() && previousKeyboard != "null") shell("ime set $previousKeyboard")
        shell(if (previousService == "null" || previousService.isEmpty()) "settings delete secure autofill_service" else "settings put secure autofill_service $previousService")
    }

    private fun openForm(webDomain: String? = null) {
        // A form opened before goes first, so the one found is the new one.
        device.pressHome()
        device.wait(Until.gone(By.res(FORM_PACKAGE, "login_username")), TIMEOUT)
        val intent =
            Intent()
                .setClassName(FORM_PACKAGE, FORM_ACTIVITY)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK)
                .putExtra("web_domain", webDomain)
        instrumentation.context.startActivity(intent)
        val username = device.wait(Until.findObject(By.res(FORM_PACKAGE, "login_username")), TIMEOUT)
        assertNotNull(username)
        username.click()
    }

    private fun waitFor(text: String): UiObject2 = checkNotNull(device.wait(Until.findObject(By.text(text)), TIMEOUT)) { "no \"$text\" on screen" }

    private fun field(name: String): UiObject2 = device.findObject(By.res(FORM_PACKAGE, name))

    private fun assertFilled(username: String, password: String) {
        device.wait(Until.hasObject(By.res(FORM_PACKAGE, "login_username").text(username)), TIMEOUT)
        assertEquals(username, field("login_username").text)
        assertEquals(password, field("login_password").text)
    }

    @Test
    fun theFirstFillIntoAnAppAsksThenTheNextFillsAtOnce() {
        openForm()
        // The dropdown shows the login's title and user name, nothing else of it.
        waitFor(FORM_LOGIN).click()
        waitFor(string(R.string.autofill_confirm_app_title, FORM_LOGIN, FORM_LABEL))
        waitFor(string(R.string.autofill_fill)).click()
        assertFilled("tester", "test-secret")

        openForm()
        waitFor(FORM_LOGIN).click()
        assertFilled("tester", "test-secret")
        assertFalse(device.hasObject(By.text(string(R.string.autofill_fill))))
    }

    @Test
    fun aLockedVaultOffersToUnlockThenFills() {
        runBlocking { app.graph.session.lock().join() }
        openForm()
        assertFalse(device.hasObject(By.text(FORM_LOGIN)))
        waitFor(string(R.string.autofill_locked_title)).click()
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
        waitFor(string(R.string.autofill_search_title))
        assertFalse(device.hasObject(By.text("GitHub")))
    }

    @Test
    fun noMatchMeansSearchInsideTheApp() {
        openForm()
        waitFor(string(R.string.autofill_search_title)).click()
        waitFor(string(R.string.autofill_pick_title))
        device.findObject(By.clazz("android.widget.EditText")).text = "Mail"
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
        waitFor(string(R.string.autofill_refused_title)).click()
        waitFor(string(R.string.autofill_refused_dialog_title))
        waitFor(string(R.string.action_close)).click()
        assertFalse(device.hasObject(By.text(FORM_LOGIN)))
        assertEquals("", field("login_password").text.orEmpty().takeUnless { it == "Password" }.orEmpty())
    }

    private companion object {
        const val MASTER = "phone master password"
        const val SERVICE = "dev.sshkeymanager.android/.autofill.VaultAutofillService"
        const val FORM_PACKAGE = "dev.sshkeymanager.android.test"
        const val FORM_ACTIVITY = "dev.sshkeymanager.android.autofill.LoginFormActivity"
        const val FORM_LABEL = "Login form"
        const val FORM_LOGIN = "Login form account"
        const val TIMEOUT = 15_000L
    }
}
