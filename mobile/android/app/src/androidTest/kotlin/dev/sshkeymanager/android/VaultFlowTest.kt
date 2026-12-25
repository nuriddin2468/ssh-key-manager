package dev.sshkeymanager.android

import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithContentDescription
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTextReplacement
import androidx.test.ext.junit.runners.AndroidJUnit4
import dev.sshkeymanager.android.core.LoginInput
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.RuleChain
import org.junit.runner.RunWith

/** The app end to end on the device: the test vault, unlock and lock, and an entry's round trip. */
@RunWith(AndroidJUnit4::class)
class VaultFlowTest {
    private val fresh = FreshApp()
    private val compose = createAndroidComposeRule<MainActivity>()

    @get:Rule val rules: RuleChain = RuleChain.outerRule(fresh).around(compose)

    private fun string(id: Int, vararg args: Any) = fresh.app.getString(id, *args)

    private fun waitFor(text: String) =
        compose.waitUntil(30_000) { compose.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty() }

    /** Waits for the entry's own screen, which has the Edit button. */
    private fun waitForDetail() =
        compose.waitUntil(30_000) {
            compose.onAllNodesWithContentDescription(string(R.string.detail_edit)).fetchSemanticsNodes().isNotEmpty()
        }

    /** Opens the entry's form, and waits for what the entry has: typed before, it would be replaced. */
    private fun edit(title: String) {
        compose.onNodeWithContentDescription(string(R.string.detail_edit)).performClick()
        compose.waitUntil(30_000) { compose.onAllNodes(hasSetTextAction() and hasText(title)).fetchSemanticsNodes().isNotEmpty() }
    }

    /** By the button's own action, not a touch: the keyboard that comes up moves the button from under it. */
    private fun save() = compose.onNodeWithText(string(R.string.action_save)).performSemanticsAction(SemanticsActions.OnClick)

    private fun openWithTestVault() {
        // The first screen comes once the vault's files were looked at, off the main thread.
        compose.waitUntil(30_000) {
            compose.onAllNodesWithText(string(R.string.novault_debug_action)).fetchSemanticsNodes().isNotEmpty()
        }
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
    }

    @Test
    fun unlockAndLock() {
        openWithTestVault()
        compose.onNodeWithContentDescription(string(R.string.action_lock)).performClick()
        waitFor(string(R.string.unlock_title))
        // The core drops the vault on its own thread, a moment later.
        compose.waitUntil(5_000) { !fresh.app.graph.vault.isUnlocked() }

        val field = compose.onAllNodes(hasSetTextAction())[0]
        field.performTextInput("wrong")
        compose.onNodeWithText(string(R.string.unlock_action)).performClick()
        waitFor(string(R.string.error_wrong_master))

        field.performTextReplacement(MASTER)
        compose.onNodeWithText(string(R.string.unlock_action)).performClick()
        waitFor("GitHub")
        assertTrue(fresh.app.graph.vault.isUnlocked())
    }

    @Test
    fun unlockWithTheRecoveryKey() {
        openWithTestVault()
        val key = fresh.app.graph.phoneVault.testVaultRecoveryKey()
        compose.onNodeWithContentDescription(string(R.string.action_lock)).performClick()
        waitFor(string(R.string.unlock_title))
        compose.waitUntil(5_000) { !fresh.app.graph.vault.isUnlocked() }

        // Back goes to the master password, not out of the app.
        compose.onNodeWithText(string(R.string.unlock_forgot)).performScrollTo().performClick()
        waitFor(string(R.string.recover_title))
        compose.activityRule.scenario.onActivity { it.onBackPressedDispatcher.onBackPressed() }
        waitFor(string(R.string.unlock_title))
        compose.onNodeWithText(string(R.string.unlock_forgot)).performScrollTo().performClick()

        val fields = compose.onAllNodes(hasSetTextAction())
        // By the button's own action, not a touch where it was a moment ago:
        // the keyboard that comes up moves it.
        val open = compose.onNodeWithText(string(R.string.recover_action))
        fields[0].performTextInput("0000-0000")
        fields[1].performTextInput("another master password")
        fields[2].performTextInput("another master password")
        open.performSemanticsAction(SemanticsActions.OnClick)
        waitFor(string(R.string.error_wrong_recovery))

        // As pasted, with the line break after it.
        fields[0].performTextReplacement(key + "\n")
        open.performSemanticsAction(SemanticsActions.OnClick)
        waitFor("GitHub")
        fresh.app.graph.phoneVault.verifyMasterPassword("another master password")
    }

    @Test
    fun anEntrysPasswordIsShownOnlyWhenAsked() {
        openWithTestVault()
        compose.onNodeWithText("GitHub").performClick()
        val password = string(R.string.field_password)
        compose.onNodeWithContentDescription(string(R.string.action_show, password)).performClick()
        compose.onNodeWithContentDescription(string(R.string.action_hide, password)).assertExists()
        compose.onNodeWithContentDescription(string(R.string.action_hide, password)).performClick()
        compose.onNodeWithText("••••••••••••").assertExists()
    }

    @Test
    fun anEntryRoundTrip() {
        openWithTestVault()
        compose.onNodeWithText(string(R.string.logins_add), useUnmergedTree = true).performClick()
        val fields = compose.onAllNodes(hasSetTextAction())
        fields[0].performTextInput("Bank")
        fields[1].performTextInput("me@example.com")
        fields[2].performTextInput("s3cret!")
        save()
        waitForDetail()
        compose.onNodeWithText("me@example.com").assertExists()

        // Edit: a new title, the password kept.
        edit("Bank")
        compose.onAllNodes(hasSetTextAction())[0].performTextReplacement("Bank (old)")
        save()
        waitForDetail()
        val id = fresh.app.graph.vault.logins().single { it.title == "Bank (old)" }.id
        assertTrue(fresh.app.graph.vault.password(id) == "s3cret!")

        // To the recycle bin, and back.
        compose.onNodeWithText(string(R.string.detail_trash)).performScrollTo().performClick()
        compose.onAllNodesWithText(string(R.string.detail_trash))[1].performClick()
        waitFor(string(R.string.detail_restore))
        assertTrue(fresh.app.graph.vault.login(id).login.inTrash)
        compose.onNodeWithText(string(R.string.detail_restore)).performScrollTo().performClick()
        waitFor(string(R.string.detail_trash))
        assertFalse(fresh.app.graph.vault.login(id).login.inTrash)
    }

    /** Another device's change to an entry, as a sync writes it: past the app, with its form open. */
    private fun syncs(id: String, change: (LoginInput) -> LoginInput) {
        val vault = fresh.app.graph.phoneVault
        val now = vault.login(id)
        vault.updateLogin(id, change(LoginInput(now.login.title, now.login.username, now.login.url, now.notes)))
    }

    @Test
    fun aFormLeftOpenNeverOverwritesWhatASyncBrought() {
        openWithTestVault()
        val vault = fresh.app.graph.phoneVault
        val id = vault.logins().single { it.title == "GitHub" }.id
        compose.onNodeWithText("GitHub").performClick()
        waitForDetail()

        // The notes here, the user name there: both are kept, and nothing is asked.
        edit("GitHub")
        val fields = compose.onAllNodes(hasSetTextAction())
        fields[4].performScrollTo().performTextReplacement("typed here")
        syncs(id) { it.copy(username = "computer@example.com") }
        save()
        waitForDetail()
        compose.onNodeWithText("computer@example.com").assertExists()
        assertEquals("typed here", vault.login(id).notes)

        // The user name on both, and to the recycle bin there: the user is asked.
        edit("GitHub")
        fields[1].performTextReplacement("phone@example.com")
        syncs(id) { it.copy(username = "other@example.com") }
        vault.trashLogin(id)
        save()
        waitFor(string(R.string.edit_clash_title))
        compose.onNodeWithText(string(R.string.edit_clash_both, string(R.string.field_username))).assertExists()
        assertEquals("other@example.com", vault.login(id).login.username)

        // Back in the form, it still says what saving does.
        compose.onNodeWithText(string(R.string.edit_clash_keep)).performClick()
        compose.onNodeWithText(string(R.string.edit_clash_title)).assertDoesNotExist()
        compose.onNodeWithText(string(R.string.edit_clash_bin)).assertExists()
        save()
        waitForDetail()
        val login = vault.login(id).login
        assertEquals("phone@example.com", login.username)
        assertFalse(login.inTrash)
    }

    private companion object {
        const val MASTER = "phone master password"
    }
}
