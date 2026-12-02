package dev.sshkeymanager.android

import android.content.ClipboardManager
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithContentDescription
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import dev.sshkeymanager.android.clipboard.SecretClipboard
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.RuleChain
import org.junit.runner.RunWith

/**
 * Environments and server details end to end on the device, with the debug
 * build's made-up vault and hosts: the bridge, the screens and the
 * clipboard together.
 */
@RunWith(AndroidJUnit4::class)
class EnvsAndServersTest {
    private val fresh = FreshApp()
    private val compose = createAndroidComposeRule<MainActivity>()

    @get:Rule val rules: RuleChain = RuleChain.outerRule(fresh).around(compose)

    private fun string(id: Int, vararg args: Any) = fresh.app.getString(id, *args)

    private fun waitFor(text: String) =
        compose.waitUntil(30_000) { compose.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty() }

    private fun waitForDescription(text: String) =
        compose.waitUntil(30_000) { compose.onAllNodesWithContentDescription(text).fetchSemanticsNodes().isNotEmpty() }

    private fun openWithTestVault() {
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
        // The system's question about notifications would cover the app.
        fresh.app.getSharedPreferences("terminal", 0).edit().putBoolean("notifications-asked", true).commit()
    }

    private fun menu(item: Int) {
        compose.onNodeWithContentDescription(string(R.string.action_more)).performClick()
        compose.onNodeWithText(string(item)).performClick()
    }

    @Test
    fun anEnvironmentsValuesAreShownOneAtATimeAndCopied() {
        openWithTestVault()
        menu(R.string.menu_environments)
        // Personal, then Work in its two parts.
        waitFor("Work")
        compose.onNodeWithText(string(R.string.envs_personal)).assertExists()
        compose.onNodeWithText("api").assertExists()
        compose.onNodeWithText("web").assertExists()
        compose.onNodeWithText("staging").performClick()
        waitFor("DATABASE_URL")
        compose.onNodeWithText("Work · api").assertExists()
        compose.onNodeWithText("Deployed from main on every merge.").assertExists()

        // Hidden until shown, and one at a time.
        val database = "postgres://shop:Kx8vN2qTz@db-staging:5432/shop"
        assertTrue(compose.onAllNodesWithText(database).fetchSemanticsNodes().isEmpty())
        compose.onNodeWithContentDescription(string(R.string.action_show, "DATABASE_URL")).performClick()
        waitFor(database)
        compose.onNodeWithContentDescription(string(R.string.action_show, "PORT")).performClick()
        waitFor("8080")
        assertTrue(compose.onAllNodesWithText(database).fetchSemanticsNodes().isEmpty())

        // A shared value: its badge, and its value as computers resolve it.
        val shared = fresh.app.resources.getQuantityString(R.plurals.envs_shared, 2, 2)
        compose.onNodeWithContentDescription(shared, useUnmergedTree = true).assertExists()
        val clipboard = fresh.app.getSystemService(ClipboardManager::class.java)
        compose.onNodeWithContentDescription(string(R.string.action_copy, "STRIPE_KEY")).performScrollTo().performClick()
        compose.waitUntil(10_000) { clipboard.primaryClip?.getItemAt(0)?.text == "made-up-stripe-key-4eC39HqLyjWD" }
        assertTrue(clipboard.primaryClipDescription!!.extras!!.getBoolean(SecretClipboard.IS_SENSITIVE))

        // A plain value is copied as computers copy it: kept out of
        // clipboard history too, and not cleared.
        compose.onNodeWithContentDescription(string(R.string.action_copy, "PORT")).performScrollTo().performClick()
        compose.waitUntil(10_000) { clipboard.primaryClip?.getItemAt(0)?.text == "8080" }
        assertTrue(clipboard.primaryClipDescription!!.extras!!.getBoolean(SecretClipboard.IS_SENSITIVE))
        compose.runOnUiThread { fresh.app.graph.clipboard.clearSecret() }
        assertEquals("8080", clipboard.primaryClip?.getItemAt(0)?.text)
    }

    @Test
    fun aVariableWhoseSharedValueIsGoneHasNoButtons() {
        openWithTestVault()
        menu(R.string.menu_environments)
        waitFor("web")
        // web's prod: the second "prod" on the list, after api's.
        compose.onAllNodesWithText("prod")[1].performClick()
        waitFor("SENTRY_DSN")
        compose.onNodeWithText(string(R.string.envs_unresolved)).assertExists()
        assertTrue(compose.onAllNodesWithContentDescription(string(R.string.action_show, "SENTRY_DSN")).fetchSemanticsNodes().isEmpty())
        compose.onNodeWithContentDescription(string(R.string.action_show, "API_URL")).assertExists()
    }

    @Test
    fun aServersDetailsShowItsWayKeysAndVaultEntry() {
        openWithTestVault()
        menu(R.string.menu_servers)
        waitFor("web-1")
        compose.onNodeWithContentDescription(string(R.string.server_details, "web-1")).performClick()
        waitFor("web-1.example.com")
        compose.onNodeWithText("deploy").assertExists()
        // Its keys from the carried known_hosts, as ssh-keygen -l prints them.
        compose.onNodeWithText("ED25519").assertExists()
        compose.onNodeWithText(string(R.string.server_key_revoked, "ED25519")).performScrollTo().assertExists()
        compose.onNodeWithText("SHA256:AfSBs6LcyWiSru40e/p7hnRmQddEzd2DffDwna3So0I").assertExists()
        compose.onNodeWithText(string(R.string.server_login_none)).performScrollTo().assertExists()
        compose.onNodeWithContentDescription(string(R.string.action_back)).performClick()

        // Through a jump host, with its vault entry.
        waitForDescription(string(R.string.server_details, "db-staging"))
        compose.onNodeWithContentDescription(string(R.string.server_details, "db-staging")).performClick()
        waitFor("10.20.0.15")
        compose.onNodeWithText(string(R.string.server_jump)).assertExists()
        compose.onNodeWithText("bastion · ops@bastion.example.com:2222").assertExists()
        compose.onNodeWithText("SHA256:1AknmnB355dvpFBt6YxCSatzX+YzRyCwMqx8rl1TWUw").performScrollTo().assertExists()
        // The vault entry's row, not the title.
        compose.onNode(hasText("db-staging") and hasClickAction()).performScrollTo().performClick()
        waitFor(string(R.string.field_username))
        compose.onNodeWithText("deploy").assertExists()
        compose.onNodeWithContentDescription(string(R.string.action_back)).performClick()

        // One the phone can't connect to says why.
        waitFor("10.20.0.15")
        compose.onNodeWithContentDescription(string(R.string.action_back)).performClick()
        waitForDescription(string(R.string.server_details, "build-box"))
        compose.onNodeWithContentDescription(string(R.string.server_details, "build-box")).performClick()
        waitFor(string(R.string.servers_na_program, "build-box", "ProxyCommand"))
        assertEquals(
            0,
            compose.onAllNodesWithText(string(R.string.server_connect)).fetchSemanticsNodes().size,
        )
    }

    private companion object {
        const val MASTER = "phone master password"
    }
}
