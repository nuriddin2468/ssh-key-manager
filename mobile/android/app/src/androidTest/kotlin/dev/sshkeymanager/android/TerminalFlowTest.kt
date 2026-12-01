package dev.sshkeymanager.android

import android.os.SystemClock
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import dev.sshkeymanager.android.core.TestServerOptions
import dev.sshkeymanager.android.core.TestSshServer
import dev.sshkeymanager.android.terminal.TerminalTab
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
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
        compose.onNodeWithText(string(R.string.novault_debug_action)).performClick()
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
        compose.onNodeWithText(string(R.string.unknown_host_trust)).performClick()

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

        // The extra keys row is there, and Escape reaches the server.
        compose.onNodeWithContentDescription(string(R.string.key_escape)).performClick()
        compose.onNodeWithContentDescription(string(R.string.key_ctrl)).assertExists()

        // The key the user trusted is kept, to sync to computers.
        assertTrue(graph.hostStore.read().knownHosts.contains("[127.0.0.1]:${server.port()} ssh-ed25519 "))

        // Open while the app is away: the foreground service runs.
        assertTrue(graph.terminals.live.value.contains(tab))
    }

    @Test
    fun aServerKeyNotTrustedConnectsNothingAndKeepsNothing() {
        toServers()
        compose.onNodeWithText(string(R.string.unknown_host_decline)).performClick()
        waitFor(string(R.string.error_ssh_declined, ALIAS))
        assertFalse(graph.hostStore.read().knownHosts.contains("[127.0.0.1]:${server.port()}"))
    }

    private companion object {
        const val MASTER = "correct horse battery staple 42"
        const val PASSWORD = "pw for the test server"
        const val ALIAS = "flow-test"
    }
}
