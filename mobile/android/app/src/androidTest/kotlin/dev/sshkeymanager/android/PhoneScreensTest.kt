package dev.sshkeymanager.android

import android.content.res.Configuration
import android.content.res.Resources
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import dev.sshkeymanager.android.core.Answer
import dev.sshkeymanager.android.core.AutoNote
import dev.sshkeymanager.android.core.CodeKind
import dev.sshkeymanager.android.core.ConversationUi
import dev.sshkeymanager.android.core.Counts
import dev.sshkeymanager.android.core.DeviceKnown
import dev.sshkeymanager.android.core.DeviceWaits
import dev.sshkeymanager.android.core.Elsewhere
import dev.sshkeymanager.android.core.Failure
import dev.sshkeymanager.android.core.GitSite
import dev.sshkeymanager.android.core.KeyNote
import dev.sshkeymanager.android.core.LocalNetwork
import dev.sshkeymanager.android.core.LossAhead
import dev.sshkeymanager.android.core.LossQuestion
import dev.sshkeymanager.android.core.LostDevice
import dev.sshkeymanager.android.core.LostKey
import dev.sshkeymanager.android.core.MyDevice
import dev.sshkeymanager.android.core.OnlyHere
import dev.sshkeymanager.android.core.OnlyHereKind
import dev.sshkeymanager.android.core.PairingEnd
import dev.sshkeymanager.android.core.StartOverAhead
import dev.sshkeymanager.android.core.Step
import dev.sshkeymanager.android.core.SyncReport
import dev.sshkeymanager.android.core.ThereReport
import dev.sshkeymanager.android.device.Networks
import dev.sshkeymanager.android.devices.AutoNotice
import dev.sshkeymanager.android.devices.DeviceRow
import dev.sshkeymanager.android.devices.LossAnswers
import dev.sshkeymanager.android.devices.LossScreen
import dev.sshkeymanager.android.devices.LossState
import dev.sshkeymanager.android.devices.LostScreen
import dev.sshkeymanager.android.devices.LostState
import dev.sshkeymanager.android.devices.MarkAnswers
import dev.sshkeymanager.android.devices.MarkLostScreen
import dev.sshkeymanager.android.devices.MarkState
import dev.sshkeymanager.android.devices.StartOverAnswers
import dev.sshkeymanager.android.devices.StartOverScreen
import dev.sshkeymanager.android.devices.StartOverState
import dev.sshkeymanager.android.devices.SyncState
import dev.sshkeymanager.android.devices.SyncStatus
import dev.sshkeymanager.android.pairing.CheckedCode
import dev.sshkeymanager.android.pairing.PairingBridge
import dev.sshkeymanager.android.pairing.PairingFlow
import dev.sshkeymanager.android.pairing.PairingViewModel
import dev.sshkeymanager.android.setup.receivedSummary
import dev.sshkeymanager.android.ui.AutoSyncNotices
import dev.sshkeymanager.android.ui.Navigator
import dev.sshkeymanager.android.ui.Route
import dev.sshkeymanager.android.ui.components.UserConfirm
import java.util.Locale
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.flow.MutableSharedFlow
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * What the phone's screens show at the moments the first run with a real
 * phone looked at: the six digits at the code compare, a sync that failed,
 * what a sync changed on both sides, and what came with a vault; and what
 * automatic syncs show: a row's notes and the snackbar after one.
 */
@RunWith(AndroidJUnit4::class)
class PhoneScreensTest {
    @get:Rule val compose = createComposeRule()

    private val context = InstrumentationRegistry.getInstrumentation().targetContext

    private fun string(id: Int, vararg args: Any) = context.getString(id, *args)

    private object Home : Networks {
        override fun current() = listOf(LocalNetwork("192.168.1.40", 24u))

        override fun onLocalNetwork() = true
    }

    /** The core, scripted: it asks the user to compare `482913`, then adds the phone on a match. */
    private class ComparingCore : PairingBridge {
        val answers = LinkedBlockingQueue<Answer>()

        override fun read(text: String, networks: List<LocalNetwork>): CheckedCode =
            object : CheckedCode {
                override val kind = CodeKind.ADD
                override val key = "key of Mac mini"
            }

        override fun pair(code: CheckedCode, ui: ConversationUi): PairingEnd {
            ui.show("Mac mini", Step.Compare("482913"))
            repeat(200) {
                val said = ui.answer(100u)
                if (said != Answer.NOT_YET) {
                    answers.put(said)
                    return if (said == Answer.MATCHES) PairingEnd.Added("Mac mini") else PairingEnd.Failed(Failure.DECLINED)
                }
            }
            return PairingEnd.Failed(Failure.TIMED_OUT)
        }

        override fun give(code: CheckedCode, ui: ConversationUi) = error("not giving")

        override fun cancel() {}
    }

    @Test
    fun theSixDigitsShowAtTheCodeCompare() {
        val core = ComparingCore()
        val model = PairingViewModel(core, Home, onReceived = {})
        // Scanned: straight to the conversation, no camera in this test.
        compose.runOnUiThread {
            model.scan()
            model.onScanned("sshkm:add?v=1&…")
        }
        compose.setContent { PairingFlow(viewModel = model, debugCard = null) }
        compose.waitUntil(5_000) {
            runCatching { compose.onNodeWithText("482 913").assertIsDisplayed() }.isSuccess
        }
        compose.onNodeWithText(string(R.string.pair_compare_title)).assertIsDisplayed()
        // Read out digit by digit.
        compose.onNodeWithContentDescription("4 8 2 9 1 3").assertIsDisplayed()
        compose.onNodeWithText(string(R.string.pair_matches)).performClick()
        assertEquals(Answer.MATCHES, core.answers.poll(5, TimeUnit.SECONDS))
        compose.waitUntil(5_000) {
            runCatching { compose.onNodeWithText(string(R.string.pair_added, "Mac mini")).assertIsDisplayed() }.isSuccess
        }
    }

    @Test
    fun aSyncThatFailedSaysSoAndWhy() {
        compose.setContent {
            SyncStatus(SyncState.Failed("Nuriddins-MBP", Failure.NOT_REACHED), onCancel = {}, onDismiss = {})
        }
        compose.onNodeWithText(string(R.string.sync_failed)).assertIsDisplayed()
        compose.onNodeWithText(string(R.string.sync_failure_not_reached)).assertIsDisplayed()
    }

    private val zero = Counts(0u, 0u, 0u)

    private fun report(there: ThereReport?) =
        SyncReport(
            hosts = zero,
            keysAdded = 0u,
            keysDiffer = emptyList(),
            devicesAdded = emptyList(),
            deferred = 0u,
            deferredThere = 0u,
            conflicts = 0u,
            failed = 0u,
            logins = zero,
            environments = zero,
            shared = zero,
            folders = zero,
            vaultNotSynced = null,
            there = there,
            record = null,
        )

    @Test
    fun aSyncSaysWhatChangedOnBothSidesAndWhatIsNotKnown() {
        var sync: SyncState by mutableStateOf(
            SyncState.Done(
                "Nuriddins-MBP",
                report(ThereReport(zero, 0u, Counts(0u, 1u, 0u), zero, zero, zero)),
            ),
        )
        compose.setContent { SyncStatus(sync, onCancel = {}, onDismiss = {}) }
        // Here nothing; there the login it took.
        compose.onNodeWithText(string(R.string.devices_this)).assertIsDisplayed()
        compose.onNodeWithText(string(R.string.sync_nothing_to_change)).assertIsDisplayed()
        compose.onNodeWithText("Nuriddins-MBP").assertIsDisplayed()
        compose.onNodeWithText(string(R.string.sync_logins, 0, 1, 0)).assertIsDisplayed()

        // An older computer doesn't say: not known, not "nothing".
        sync = SyncState.Done("Nuriddins-MBP", report(null))
        compose.onNodeWithText(string(R.string.sync_there_unknown)).assertIsDisplayed()
    }

    private fun resources(locale: Locale): Resources {
        val configuration = Configuration(context.resources.configuration).apply { setLocale(locale) }
        return context.createConfigurationContext(configuration).resources
    }

    @Test
    fun whatCameIsOneLineAndNamesServerPasswordsOnlyWhenSomeCame() {
        val english = resources(Locale.ENGLISH)
        assertEquals("1 login", receivedSummary(english, 1, 0))
        assertEquals("12 logins and 1 server password", receivedSummary(english, 12, 1))
        assertEquals("2 logins and 3 server passwords", receivedSummary(english, 2, 3))
        val russian = resources(Locale.forLanguageTag("ru"))
        assertEquals("5 логинов и 2 пароля от серверов", receivedSummary(russian, 5, 2))
        assertEquals("1 логин", receivedSummary(russian, 1, 0))
    }

    private fun device(name: String, waits: DeviceWaits? = null, auto: AutoNote? = null) =
        MyDevice(
            key = "key of $name",
            name = name,
            `this` = false,
            phone = false,
            lastSync = null,
            learnedFrom = null,
            waits = waits,
            auto = auto,
        )

    @Test
    fun aRowSaysWhatWaitsAndWhatAutomaticSyncsWithItSay() {
        compose.setContent {
            Column {
                DeviceRow(
                    device("iMac", DeviceWaits(3u, 0u), AutoNote.Failing(Failure.TIMED_OUT)),
                    here = true,
                    busy = false,
                    onSync = {},
                    onRename = {},
                )
                DeviceRow(device("ThinkPad", auto = AutoNote.Learn), here = true, busy = false, onSync = {}, onRename = {})
            }
        }
        // What waits, and why automatic syncs failed; its button reviews.
        compose.onNodeWithText(context.resources.getQuantityString(R.plurals.devices_waits, 3, 3)).assertIsDisplayed()
        compose
            .onNodeWithText(string(R.string.devices_auto_failed, string(R.string.devices_auto_reason_timed_out)))
            .assertIsDisplayed()
        compose.onNodeWithContentDescription(string(R.string.devices_review_with, "iMac")).assertIsEnabled()
        // Not taught yet: one sync by hand teaches it.
        compose.onNodeWithText(string(R.string.devices_auto_learn)).assertIsDisplayed()
        compose.onNodeWithContentDescription(string(R.string.devices_sync_with, "ThinkPad")).assertIsEnabled()
    }

    @Test
    fun aRowSaysThatADeviceCameThroughALostOneAndThatItIsNotOnTheNewKey() {
        var mine = 0
        compose.setContent {
            Column {
                DeviceRow(
                    device("iMac").copy(throughLost = true, keyNote = KeyNote.BEHIND),
                    here = true,
                    busy = false,
                    onSync = {},
                    onRename = {},
                    onMine = { mine++ },
                )
                DeviceRow(device("ThinkPad").copy(keyNote = KeyNote.OLD), here = false, busy = false, onSync = {}, onRename = {})
                DeviceRow(device("Office").copy(keyNote = KeyNote.RECOVERY), here = true, busy = false, onSync = {}, onRename = {})
            }
        }
        compose.onNodeWithText(string(R.string.devices_through_lost)).assertIsDisplayed()
        compose.onNodeWithText(string(R.string.devices_key_behind_here)).assertIsDisplayed()
        compose.onNodeWithText(string(R.string.devices_key_old)).assertIsDisplayed()
        compose.onNodeWithText(string(R.string.devices_key_recovery)).assertIsDisplayed()
        // One button, named with its device.
        compose.onNodeWithContentDescription(string(R.string.devices_mine_named, "iMac")).performClick()
        assertEquals(1, mine)
        compose.onNodeWithContentDescription(string(R.string.devices_mine_named, "ThinkPad")).assertDoesNotExist()
    }

    @Test
    fun aRowMarksItsDeviceLost() {
        val lost = mutableListOf<String>()
        compose.setContent {
            Column {
                DeviceRow(device("iMac"), here = true, busy = false, onSync = {}, onRename = {}, onLost = { lost += "iMac" })
                DeviceRow(
                    device("Pixel").copy(phone = true, throughLost = true),
                    here = false,
                    busy = false,
                    onSync = {},
                    onRename = {},
                    onLost = { lost += "Pixel" },
                )
                DeviceRow(device("Mine").copy(`this` = true), here = false, busy = false, onSync = {}, onRename = {})
            }
        }
        compose.onNodeWithContentDescription(string(R.string.devices_more, "iMac")).performClick()
        compose.onNodeWithText(string(R.string.devices_lost_computer)).performClick()
        compose.onNodeWithText(string(R.string.devices_lost_computer)).assertDoesNotExist()
        // One that came through a lost device has it in sight; this phone has none.
        compose.onNodeWithContentDescription(string(R.string.devices_more, "Pixel")).assertDoesNotExist()
        compose.onNodeWithContentDescription(string(R.string.devices_removed_item, "Pixel")).performClick()
        compose.onNodeWithContentDescription(string(R.string.devices_more, "Mine")).assertDoesNotExist()
        assertEquals(listOf("iMac", "Pixel"), lost)
    }

    @Test
    fun markingADeviceLostTakesThePasswordAndNamesTheOnesNotTheUsers() {
        val said = mutableListOf<String>()
        fun known(key: String, name: String, from: String?) = DeviceKnown(key, name, null, false, "2026-10-02T08:00:00Z", from, from == null)
        val renamed = known("k1", "Laptop", null).copy(firstName = "Kitchen Mac")
        val ahead = LossAhead(renamed, listOf(known("k2", "iMac", "Laptop"), known("k3", "Box", "Laptop")))
        var mark by mutableStateOf(MarkState(ahead))
        compose.setContent {
            MarkLostScreen(
                mark,
                UserConfirm(fingerprint = false) { _, _ -> },
                MarkAnswers(
                    onKey = { _, _, _ -> said += "by key" },
                    onPassword = { notMine, password -> said += "$notMine $password" },
                    onCancel = { said += "cancel" },
                ),
            )
        }
        compose.onNodeWithText(string(R.string.lost_title, "Laptop")).assertIsDisplayed()
        // Another device may go by its name now.
        compose.onNodeWithText("Kitchen Mac", substring = true).assertIsDisplayed()
        // Ticked at first: the user's.
        compose.onNodeWithText("iMac").assertIsOn()
        compose.onNodeWithText("Box").assertIsOn().performClick().assertIsOff()
        compose.onNodeWithText(string(R.string.confirm_master)).performScrollTo().performTextInput("secret")
        compose.onNodeWithText(string(R.string.confirm_with_master)).performScrollTo().performClick()
        assertEquals(listOf("[k3] secret"), said)

        // Wrong: said, the ticks kept.
        mark = mark.copy(error = R.string.error_wrong_master)
        compose.onNodeWithText(string(R.string.error_wrong_master)).assertExists()
        compose.onNodeWithText("Box").assertIsOff()
        compose.onNodeWithContentDescription(string(R.string.action_back)).performClick()
        assertEquals("cancel", said.last())

        // Removed before this phone had the vault: no date to show.
        mark = MarkState(LossAhead(known("k4", "Old iMac", null).copy(since = "", addedHere = false), emptyList()))
        compose.onNodeWithText(string(R.string.lost_title, "Old iMac")).assertIsDisplayed()
        compose.onNodeWithText(string(R.string.loss_computer)).assertIsDisplayed()
    }

    @Test
    fun startingOverNamesWhatGoesAndTakesThePassword() {
        val said = mutableListOf<String>()
        val logins = (1..12).map { OnlyHere(OnlyHereKind.LOGIN, "Login $it", changed = it == 1) }
        val synced = listOf(Elsewhere("iMac", "2026-12-20T12:00:00Z"), Elsewhere("ThinkPad", "2026-12-03T12:00:00Z"))
        fun ahead(only: List<OnlyHere>) = StartOverAhead(only, synced)
        var start by mutableStateOf(StartOverState(ahead(logins + OnlyHere(OnlyHereKind.PROJECT, "", false))))
        compose.setContent {
            StartOverScreen(
                start,
                UserConfirm(fingerprint = false) { _, _ -> },
                StartOverAnswers(
                    onKey = { _, _ -> said += "by key" },
                    onPassword = { password -> said += password },
                    onCancel = { said += "cancel" },
                ),
            )
        }
        compose.onNodeWithText(string(R.string.start_over_title)).assertIsDisplayed()
        compose.onNodeWithText(string(R.string.start_over_key)).assertExists()
        compose.onNodeWithText(string(R.string.start_over_only, 13)).assertExists()
        // Which devices have the rest; what one has otherwise says so.
        compose.onNodeWithText("iMac (", substring = true).assertExists()
        compose.onNodeWithText(string(R.string.start_over_differs, "Login 1")).assertExists()
        // The first of a long list, with how many there are of a kind; then all.
        compose.onNodeWithText(string(R.string.start_over_logins, 12)).assertExists()
        compose.onNodeWithText("Login 12").assertDoesNotExist()
        compose.onNodeWithText(string(R.string.start_over_all, 13)).performScrollTo().performClick()
        compose.onNodeWithText("Login 12").assertExists()
        compose.onNodeWithText(string(R.string.start_over_untitled)).assertExists()
        compose.onNodeWithText(string(R.string.confirm_master)).performScrollTo().performTextInput("secret")
        compose.onNodeWithText(string(R.string.confirm_with_master)).performScrollTo().performClick()
        assertEquals(listOf("secret"), said)

        // Wrong: said. Nothing only here: said too.
        start = StartOverState(ahead(emptyList()), error = R.string.error_wrong_master)
        compose.onNodeWithText(string(R.string.error_wrong_master)).assertExists()
        compose.onNodeWithText(string(R.string.start_over_elsewhere)).assertExists()
        compose.onNodeWithText("ThinkPad (", substring = true).assertExists()
        // Under way: no second yes.
        start = StartOverState(ahead(emptyList()), sending = true)
        compose.onNodeWithText(string(R.string.confirm_with_master)).assertIsNotEnabled()
        compose.onNodeWithContentDescription(string(R.string.action_back)).performClick()
        assertEquals("cancel", said.last())
    }

    @Test
    fun whatIsLeftToDoAboutALostDeviceNamesItsKeysAndWhoMayNeedThem() {
        val said = mutableListOf<String>()
        val key = LostKey("id_ed25519", "Ed25519", "SHA256:abc", listOf("iMac"), false)
        val device =
            LostDevice("k1", "Laptop", false, "2026-12-22T10:00:00Z", listOf(key), told = true, more = true, unheard = listOf("iMac", "Pixel"), recoveryRenewed = false)
        var lost by mutableStateOf(LostState(device, listOf(GitSite("GitHub", "https://github.com/settings/keys"), GitSite("git.example.com", null))))
        compose.setContent { LostScreen(lost, onDone = { said += "done" }, onLater = { said += "later" }) }
        compose.onNodeWithText(string(R.string.lost_done_title, "Laptop")).assertIsDisplayed()
        compose.onNodeWithText(string(R.string.lost_unheard, "iMac, Pixel")).assertIsDisplayed()
        compose.onNodeWithText("SHA256:abc", substring = true).assertExists()
        compose.onNodeWithText(string(R.string.lost_key_maybe, "iMac")).assertExists()
        compose.onNodeWithText(string(R.string.lost_keys_more)).assertExists()
        compose.onNodeWithText(string(R.string.lost_git_open, "GitHub")).assertExists()
        compose.onNodeWithText("git.example.com").assertExists()
        compose.onNodeWithText(string(R.string.lost_accounts)).assertExists()
        compose.onNodeWithText(string(R.string.lost_recovery)).assertExists()
        compose.onNodeWithText(string(R.string.update_later)).performScrollTo().performClick()
        compose.onNodeWithText(string(R.string.pair_done)).performScrollTo().performClick()
        assertEquals(listOf("later", "done"), said)

        // It had none: nothing to take off anywhere. The recovery key is new already.
        lost = LostState(device.copy(phone = true, keys = emptyList(), more = false, unheard = emptyList(), recoveryRenewed = true), lost.gitSites)
        compose.onNodeWithText(string(R.string.lost_keys_none, "Laptop")).assertExists()
        listOf(R.string.lost_keys, R.string.lost_git, R.string.lost_accounts, R.string.lost_recovery).forEach {
            compose.onNodeWithText(string(it)).assertDoesNotExist()
        }

        // It never said: they may be anywhere.
        lost = LostState(device.copy(keys = emptyList(), told = false, more = false), emptyList())
        compose.onNodeWithText(string(R.string.lost_keys)).assertExists()
        compose.onNodeWithText(string(R.string.lost_keys_unknown, "Laptop")).assertExists()
        compose.onNodeWithText(string(R.string.lost_git_none)).assertExists()
    }

    @Test
    fun aQuestionAboutALostDeviceTakesThePasswordOnlyToMarkOneLost() {
        val said = mutableListOf<String>()
        val question =
            LossQuestion(
                device = DeviceKnown("k1", "Laptop", null, false, "2026-10-02T08:00:00Z", "Mac mini", false),
                by = DeviceKnown("k2", "iMac", "DESKTOP-4F2A", false, "2026-11-14T18:20:00Z", null, false),
            )
        var loss by mutableStateOf(LossState(question))
        compose.setContent {
            LossScreen(
                loss,
                UserConfirm(fingerprint = false) { _, _ -> },
                LossAnswers(
                    onKeepBoth = { said += "neither" },
                    onKey = { lost, _, _ -> said += "$lost by key" },
                    onPassword = { lost, password -> said += "$lost $password" },
                    onLater = { said += "later" },
                ),
            )
        }
        compose.onNodeWithText(string(R.string.loss_title, "Laptop")).assertIsDisplayed()
        // Nothing to press before a choice, and no fingerprint where it is off.
        compose.onNodeWithText(string(R.string.confirm_with_master)).assertDoesNotExist()
        compose.onNodeWithText(string(R.string.loss_neither)).performClick()
        compose.onNodeWithText(string(R.string.confirm_with_master)).assertDoesNotExist()
        compose.onNodeWithText(string(R.string.loss_keep)).performClick()
        assertEquals(listOf("neither"), said)

        compose.onNodeWithText(string(R.string.loss_is_lost, "iMac")).performClick()
        compose.onNodeWithText(string(R.string.loss_effect, "iMac")).assertExists()
        compose.onNodeWithText(string(R.string.confirm_fingerprint)).assertDoesNotExist()
        compose.onNodeWithText(string(R.string.confirm_with_master)).assertIsNotEnabled()
        compose.onNodeWithText(string(R.string.confirm_master)).performScrollTo().performTextInput("secret")
        compose.onNodeWithText(string(R.string.confirm_with_master)).performScrollTo().performClick()
        assertEquals("BY secret", said.last())

        // Wrong: said, the choice kept.
        loss = loss.copy(error = R.string.error_wrong_master)
        compose.onNodeWithText(string(R.string.error_wrong_master)).assertExists()
        compose.onNodeWithText(string(R.string.loss_effect, "iMac")).assertExists()
        compose.onNodeWithContentDescription(string(R.string.action_back)).performClick()
        assertEquals("later", said.last())
    }

    @Test
    fun anAutomaticSyncsSnackbarOpensItsUndoAndWhatWaitsOpensMyDevicesFromElsewhere() {
        val notices = MutableSharedFlow<AutoNotice>(extraBufferCapacity = 4)
        val navigator = Navigator()
        val snackbar = SnackbarHostState()
        compose.setContent {
            SnackbarHost(snackbar)
            AutoSyncNotices(notices, snackbar, navigator)
        }
        compose.waitUntil(5_000) { notices.subscriptionCount.value > 0 }

        // What it changed here, with Undo… for that sync.
        notices.tryEmit(AutoNotice.Synced("MacBook Pro", 2, "record-1"))
        compose.onNodeWithText(context.resources.getQuantityString(R.plurals.auto_synced, 2, "MacBook Pro", 2)).assertIsDisplayed()
        compose.onNodeWithText(string(R.string.auto_undo)).performClick()
        compose.waitForIdle()
        assertEquals(Route.SyncUndo("record-1"), navigator.top.route)

        // What waits, on My devices: said, with nothing to open.
        compose.runOnUiThread { navigator.push(Route.Devices) }
        notices.tryEmit(AutoNotice.Waits("iMac"))
        compose.onNodeWithText(string(R.string.auto_waits, "iMac")).assertIsDisplayed()
        compose.onNodeWithText(string(R.string.auto_waits_open)).assertDoesNotExist()

        // A question about a lost device, the same.
        notices.tryEmit(AutoNotice.Asks("iMac", "Laptop"))
        compose.onNodeWithText(string(R.string.loss_notice, "iMac", "Laptop")).assertIsDisplayed()
        compose.onNodeWithText(string(R.string.auto_waits_open)).assertDoesNotExist()

        // Elsewhere, Open goes to My devices.
        compose.runOnUiThread { navigator.pop() }
        notices.tryEmit(AutoNotice.Waits("Mac mini"))
        compose.onNodeWithText(string(R.string.auto_waits, "Mac mini")).assertIsDisplayed()
        compose.onNodeWithText(string(R.string.auto_waits_open)).performClick()
        compose.waitForIdle()
        assertEquals(Route.Devices, navigator.top.route)
    }
}
