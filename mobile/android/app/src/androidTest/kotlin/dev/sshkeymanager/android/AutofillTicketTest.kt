package dev.sshkeymanager.android

import android.app.Activity
import android.os.Build
import android.service.autofill.Dataset
import android.view.View
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import dev.sshkeymanager.android.autofill.AutofillActivity
import dev.sshkeymanager.android.autofill.FillLaunch
import dev.sshkeymanager.android.autofill.LaunchTickets
import dev.sshkeymanager.android.autofill.Requesters
import dev.sshkeymanager.android.core.LoginInput
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * A suggestion fills silently once: [AutofillActivity] takes its ticket, so
 * the same suggestion sent again, or one with a ticket this process never
 * issued, asks first even for a login the app may have without asking.
 * The activity is started here as Android starts it for a suggestion.
 */
@RunWith(AndroidJUnit4::class)
class AutofillTicketTest {
    @get:Rule val fresh = FreshApp()

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val device = UiDevice.getInstance(instrumentation)
    private val app get() = fresh.app
    private lateinit var loginId: String

    @Before
    fun setUp() {
        val requester = Requesters(app.packageManager).of(OTHER_APP, null, null)
        assumeTrue("$OTHER_APP isn't installed: run the tests through Gradle, which installs :otherapp", requester.signers.isNotEmpty())
        runBlocking {
            app.graph.phoneVault.receiveTestVault(app.cacheDir.path)
            app.graph.session.load()
            app.graph.session.setMasterPassword(MASTER)
            loginId =
                app.graph.session.change {
                    addLogin(LoginInput(title = "Other app", username = "tester", url = "androidapp://$OTHER_APP", password = "secret"))
                }
            // The user allowed it before: it fills without asking now.
            app.graph.session.read { app.graph.autofill.fill(requester, loginId, true, false) }
        }
    }

    /** The activity as a suggestion with `ticket` opens it. */
    private fun open(ticket: String?): ActivityScenario<AutofillActivity> {
        lateinit var ids: Pair<AutofillId, AutofillId>
        instrumentation.runOnMainSync { ids = View(app).autofillId to View(app).autofillId }
        val launch = FillLaunch(FillLaunch.Mode.LOGIN, loginId, OTHER_APP, null, null, ids.first, ids.second, ticket)
        return ActivityScenario.launchActivityForResult(launch.intent(app))
    }

    private fun assertFilled(scenario: ActivityScenario<AutofillActivity>) {
        val result = scenario.result
        assertEquals(Activity.RESULT_OK, result.resultCode)
        val dataset =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                result.resultData.getParcelableExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, Dataset::class.java)
            } else {
                @Suppress("DEPRECATION")
                result.resultData.getParcelableExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT)
            }
        assertNotNull(dataset)
    }

    private fun assertAsksThenNotFilled(scenario: ActivityScenario<AutofillActivity>) {
        assertNotNull(device.wait(Until.findObject(By.text(app.getString(R.string.autofill_confirm_again_body))), TIMEOUT))
        device.findObject(By.text(app.getString(R.string.autofill_dont_fill))).click()
        assertEquals(Activity.RESULT_CANCELED, scenario.result.resultCode)
    }

    @Test
    fun aSuggestionJustOfferedFillsAtOnce() {
        assertFilled(open(LaunchTickets.issue()))
    }

    @Test
    fun theSameSuggestionSentAgainAsks() {
        val ticket = LaunchTickets.issue()
        assertFilled(open(ticket))
        assertAsksThenNotFilled(open(ticket))
    }

    @Test
    fun aTicketThisProcessNeverIssuedAsks() {
        assertAsksThenNotFilled(open("0123456789abcdef0123456789abcdef"))
        assertAsksThenNotFilled(open(null))
    }

    private companion object {
        const val MASTER = "phone master password"
        const val OTHER_APP = "dev.sshkeymanager.otherapp"
        const val TIMEOUT = 45_000L
    }
}
