package dev.sshkeymanager.android

import android.app.ActivityManager
import android.app.KeyguardManager
import android.os.Build
import android.os.SystemClock
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import dev.sshkeymanager.android.core.TestServerOptions
import dev.sshkeymanager.android.core.TestSshServer
import dev.sshkeymanager.android.terminal.PhoneKeyState
import dev.sshkeymanager.android.terminal.TerminalService
import dev.sshkeymanager.android.terminal.TerminalTab
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.RuleChain
import org.junit.runner.RunWith

/**
 * The terminal end to end on the device, against the debug build's own SSH
 * server on 127.0.0.1: the unknown-host question, signing in, the shell,
 * the extra keys, and the trusted key kept in the carried `known_hosts`.
 */
@RunWith(AndroidJUnit4::class)
class TerminalFlowTest {
    private val fresh = FreshApp()
    private val compose = createAndroidComposeRule<MainActivity>()

    @get:Rule val rules: RuleChain = RuleChain.outerRule(fresh).around(compose)

    private lateinit var server: TestSshServer
    private val graph get() = fresh.app.graph

    private fun string(id: Int, vararg args: Any) = fresh.app.getString(id, *args)

    private fun waitFor(text: String) =
        compose.waitUntil(30_000) { compose.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty() }

    /** What the session's screen shows, read on the main thread, where the emulator lives. */
    private fun screen(tab: TerminalTab): String {
        var text = ""
        InstrumentationRegistry.getInstrumentation().runOnMainSync { text = tab.session.emulator.screen.transcriptText }
        return text
    }

    @Before
    fun aServer() {
        server = TestSshServer.start(TestServerOptions(hostKeySeed = 9u, password = PASSWORD))
        // The system's question about notifications would cover the app.
        fresh.app.getSharedPreferences("terminal", 0).edit().putBoolean("notifications-asked", true).commit()
    }

    @After
    fun stop() {
        InstrumentationRegistry.getInstrumentation().runOnMainSync { graph.terminals.closeAll() }
        server.stop()
    }

    /** The test vault and hosts, unlocked, and the servers list with [ALIAS] on this test's server. */
    private fun toServers() {
        waitFor(string(R.string.novault_debug_action))
        compose.onNodeWithText(string(R.string.novault_debug_action)).performScrollTo().performClick()
        // What came, then this phone's master password.
        waitFor(string(R.string.received_title_test))
        compose.onNodeWithText(string(R.string.received_keep)).performScrollTo().performClick()
        waitFor(string(R.string.setup_title))
        val fields = compose.onAllNodes(hasSetTextAction())
        fields[0].performTextInput(MASTER)
        fields[1].performTextInput(MASTER)
        compose.onNodeWithText(string(R.string.setup_action)).performClick()
        waitFor("GitHub")
        graph.hostStore.seedTestServer(ALIAS, server.port())
        compose.onNodeWithContentDescription(string(R.string.action_more)).performClick()
        compose.onNodeWithText(string(R.string.menu_servers)).performClick()
        waitFor(ALIAS)
        compose.onNodeWithText(ALIAS).performClick()
        waitFor(string(R.string.unknown_host_title))
        // The fingerprint to check is the server's own.
        compose.onNodeWithText(server.fingerprint()).assertExists()
    }

    @Test
    fun aTrustedServerSignsInAndItsShellRuns() {
        toServers()
        trust()

        // The server takes no key: the password, which the vault doesn't have.
        waitFor(string(R.string.sign_in_password_title, "tester", ALIAS))
        compose.onAllNodes(hasSetTextAction())[0].performTextInput(PASSWORD)
        compose.onNodeWithText(string(R.string.sign_in_action)).performClick()

        val tab = graph.terminals.tabs.value.single()
        compose.waitUntil(30_000) { tab.state.value == TerminalTab.State.Open }
        compose.waitUntil(10_000) { screen(tab).contains("Welcome to the sshkm test server") }

        // What is typed reaches the server, and the screen's size with it.
        // The layout may still settle (insets after the dialog): ask until
        // the server's answer is the terminal's size now.
        compose.waitForIdle()
        var asked = 0L
        compose.waitUntil(15_000) {
            val now = SystemClock.uptimeMillis()
            if (now - asked > 1_000) {
                asked = now
                InstrumentationRegistry.getInstrumentation().runOnMainSync { tab.session.write("size\r") }
            }
            screen(tab).contains("${tab.columns}x${tab.rows}")
        }

        // The extra keys: Escape reaches the server as ESC.
        val before = server.received().size
        compose.onNodeWithContentDescription(string(R.string.key_escape)).performClick()
        compose.waitUntil(5_000) { server.received().drop(before).contains(ESC) }
        compose.onNodeWithContentDescription(string(R.string.key_ctrl)).assertExists()

        // The key the user trusted is kept, to sync to computers.
        assertTrue(graph.hostStore.read().knownHosts.contains("[127.0.0.1]:${server.port()} ssh-ed25519 "))

        // While it is open, the service runs in the foreground.
        assertTrue(graph.terminals.live.value.contains(tab))
        compose.waitUntil(10_000) { terminalService()?.foreground == true }
    }

    @Test
    fun theServerTakesThePhonesKeyAfterTheScreenLock() {
        assumeTrue("needs a screen lock", fresh.app.getSystemService(KeyguardManager::class.java).isDeviceSecure)
        // Android 10's prompt takes the fingerprint only: no PIN to type.
        assumeTrue("the screen lock in the prompt needs Android 11", Build.VERSION.SDK_INT >= Build.VERSION_CODES.R)
        val key = graph.phoneKeys.create() as PhoneKeyState.Ready
        server.stop()
        // A server that takes this phone's key and nothing else.
        server = TestSshServer.start(TestServerOptions(hostKeySeed = 9u, publicKey = key.publicKey))
        toServers()
        trust()

        // The system's prompt: the screen lock's PIN confirms this one signature.
        // Waited for through compose, whose clock must run for the app to
        // show the prompt at all.
        val device = UiDevice.getInstance(InstrumentationRegistry.getInstrumentation())
        val usePin = By.res("com.android.systemui", "button_use_credential")
        compose.waitUntil(30_000) { device.hasObject(usePin) }
        assertTrue(device.hasObject(By.text(string(R.string.key_prompt_title, ALIAS))))
        device.findObject(usePin).click()
        device.wait(Until.findObject(By.res("com.android.systemui", "lockPassword")), 10_000)
        device.executeShellCommand("input text $pin")
        device.executeShellCommand("input keyevent KEYCODE_ENTER")

        val tab = graph.terminals.tabs.value.single()
        compose.waitUntil(30_000) { tab.state.value == TerminalTab.State.Open }
        compose.waitUntil(10_000) { screen(tab).contains("Welcome to the sshkm test server") }
    }

    @Test
    fun aSessionThatFailsAtOnceLeavesTheAppRunning() {
        // Nothing listens there: refused within milliseconds, while the
        // service the session started is still starting.
        val closed = java.net.ServerSocket(0).use { it.localPort }
        graph.hostStore.seedTestServer("nowhere", closed.toUShort())
        lateinit var tab: TerminalTab
        InstrumentationRegistry.getInstrumentation().runOnMainSync { tab = graph.terminals.open("nowhere")!! }
        compose.waitUntil(10_000) { tab.state.value is TerminalTab.State.Failed }
        // Past the time Android gives a service to call startForeground: this
        // process would have been ended by now if it hadn't.
        Thread.sleep(12_000)
        compose.waitUntil(5_000) { terminalService() == null }
    }

    /**
     * Trusts the server's key in the dialog, until the dialog is gone: a
     * click while the dialog's window is still coming up can miss it.
     */
    private fun trust() {
        val title = string(R.string.unknown_host_title)
        repeat(3) {
            if (compose.onAllNodesWithText(title).fetchSemanticsNodes().isEmpty()) return
            compose.onNodeWithText(string(R.string.unknown_host_trust)).performClick()
            runCatching { compose.waitUntil(5_000) { compose.onAllNodesWithText(title).fetchSemanticsNodes().isEmpty() } }
        }
        assertTrue(compose.onAllNodesWithText(title).fetchSemanticsNodes().isEmpty())
    }

    /** The terminal service of this app, if it runs. */
    @Suppress("DEPRECATION")
    private fun terminalService(): ActivityManager.RunningServiceInfo? =
        fresh.app
            .getSystemService(ActivityManager::class.java)
            .getRunningServices(Int.MAX_VALUE)
            .firstOrNull { it.service.className == TerminalService::class.java.name }

    @Test
    fun aServerKeyNotTrustedConnectsNothingAndKeepsNothing() {
        toServers()
        compose.onNodeWithText(string(R.string.unknown_host_decline)).performClick()
        waitFor(string(R.string.error_ssh_declined, ALIAS))
        assertFalse(graph.hostStore.read().knownHosts.contains("[127.0.0.1]:${server.port()}"))
    }

    private val pin get() = InstrumentationRegistry.getArguments().getString("pin") ?: "1234"

    private companion object {
        const val ESC: Byte = 27
        const val MASTER = "correct horse battery staple 42"
        const val PASSWORD = "pw for the test server"
        const val ALIAS = "flow-test"
    }
}
