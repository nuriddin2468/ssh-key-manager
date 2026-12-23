package dev.sshkeymanager.android.devices

import dev.sshkeymanager.android.core.AutoNext
import dev.sshkeymanager.android.core.Counts
import dev.sshkeymanager.android.core.DeviceKnown
import dev.sshkeymanager.android.core.Failure
import dev.sshkeymanager.android.core.FoundDevice
import dev.sshkeymanager.android.core.FoundService
import dev.sshkeymanager.android.core.LocalNetwork
import dev.sshkeymanager.android.core.LossQuestion
import dev.sshkeymanager.android.core.SyncEnd
import dev.sshkeymanager.android.core.SyncReport
import dev.sshkeymanager.android.core.SyncUi
import dev.sshkeymanager.android.device.Networks
import java.util.concurrent.CopyOnWriteArrayList
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Automatic syncs on the phone (docs/auto-sync.md, section 5), on a fake clock. */
@OptIn(ExperimentalCoroutinesApi::class)
class AutoSyncTest {
    private val none = Counts(0u, 0u, 0u)

    private fun report(logins: UInt = 0u, deferred: UInt = 0u, record: String? = null) =
        SyncReport(
            hosts = none,
            keysAdded = 0u,
            keysDiffer = emptyList(),
            devicesAdded = emptyList(),
            deferred = deferred,
            deferredThere = 0u,
            conflicts = 0u,
            failed = 0u,
            logins = Counts(0u, logins, 0u),
            environments = none,
            shared = none,
            folders = none,
            vaultNotSynced = null,
            there = null,
            record = record,
        )

    private fun synced(report: SyncReport = report()) = SyncEnd.Synced("MacBook Pro", report, "mac")

    /** The core: what it is told, and a schedule that wants a sync with each device found, once. */
    private class Core : AutoBridge {
        val told = CopyOnWriteArrayList<String>()
        val synced = CopyOnWriteArrayList<String>()
        @Volatile var present: List<String> = emptyList()
        @Volatile var cancelled = 0
        var next: (Core) -> AutoNext = { core -> core.present.firstOrNull { it !in core.synced }?.let { AutoNext.Sync(it) } ?: AutoNext.Idle }
        var sync: (FoundDevice) -> SyncEnd = { SyncEnd.Synced("MacBook Pro", emptyReport, it.key) }

        /** Runs as the core is told who is here: what happens meanwhile. */
        var meanwhile: () -> Unit = {}

        /** Runs while a sync runs, once it has the phone's turn: what happens meanwhile. */
        var during: (SyncUi) -> Unit = {}

        override fun setOn(on: Boolean, byUser: Boolean) {
            told += "on=$on byUser=$byUser"
        }

        override fun recognize(services: List<FoundService>, networks: List<LocalNetwork>) =
            services.map { FoundDevice(it.name, listOf("192.168.1.24:${it.port}")) }

        override fun present(found: List<FoundDevice>) {
            present = found.map { it.key }
            told += "present=${present.joinToString(",")}"
            meanwhile()
        }

        override fun changed() {
            told += "changed"
        }

        override fun next() = next(this)

        override fun sync(device: FoundDevice, ui: SyncUi): SyncEnd {
            synced += device.key
            during(ui)
            return sync(device)
        }

        var questions: List<LossQuestion> = emptyList()

        override fun lossQuestions() = questions

        override fun reachable(reachable: Boolean) {
            told += "reachable=$reachable"
        }

        override fun cancel() {
            cancelled++
        }

        companion object {
            val emptyReport =
                Counts(0u, 0u, 0u).let { none ->
                    SyncReport(none, 0u, emptyList(), emptyList(), 0u, 0u, 0u, 0u, none, none, none, none, null, null, null)
                }
        }
    }

    /** NsdManager: what it finds, when the test says so. */
    private class Browse : Discovery {
        @Volatile var looking = false
        var starts = 0
        private var onChange: ((List<FoundService>) -> Unit)? = null

        fun find(vararg names: String) = onChange?.invoke(names.map { FoundService(it, listOf("192.168.1.24"), 4000u, "2") })

        override fun start(onChange: (List<FoundService>) -> Unit, onDenied: () -> Unit) {
            starts++
            looking = true
            this.onChange = onChange
        }

        override fun stop() {
            looking = false
            onChange = null
        }

        override fun announce(names: List<String>, port: Int, onResult: (Boolean) -> Unit) = Unit

        override fun withdraw() = Unit
    }

    private class Setting(override var autoSync: Boolean) : AutoSyncSetting

    private class Home : Networks {
        override fun current() = listOf(LocalNetwork("192.168.1.40", 24u))

        override fun onLocalNetwork() = true
    }

    /** `io`, where syncs run: a [StandardTestDispatcher] keeps one running until [runCurrent]. */
    private class World(
        val scope: TestScope,
        on: Boolean = true,
        granted: Boolean = true,
        io: CoroutineDispatcher? = null,
    ) {
        val core = Core()
        val browse = Browse()
        val setting = Setting(on)
        var changedScreens = 0
        val dispatcher = UnconfinedTestDispatcher(scope.testScheduler)
        val auto =
            AutoSync(
                bridge = core,
                discovery = browse,
                networks = Home(),
                access = LocalNetworkAccess { granted },
                setting = setting,
                scope = scope.backgroundScope,
                io = io ?: dispatcher,
                onChanged = { changedScreens++ },
                clock = { scope.testScheduler.currentTime },
                calls = dispatcher,
            )
        val notices = CopyOnWriteArrayList<AutoNotice>()

        init {
            scope.backgroundScope.launch(dispatcher) { auto.notices.toList(notices) }
        }

        /** On screen and unlocked. */
        fun open() {
            auto.foreground()
            auto.unlocked()
        }
    }

    private fun test(body: suspend TestScope.() -> Unit) = runTest(UnconfinedTestDispatcher()) { body() }

    @Test
    fun unlocking_looks_for_the_devices_syncs_with_those_due_one_at_a_time_then_stops_looking() =
        test {
            val world = World(this)
            world.open()
            assertTrue(world.browse.looking)
            world.browse.find("mac", "pc")
            assertEquals(listOf("mac", "pc"), world.core.synced)
            // Past the 30 seconds: no longer looking, and nobody counts as here.
            advanceTimeBy(AutoSync.WINDOW_MS + 1)
            assertFalse(world.browse.looking)
            assertEquals("present=", world.core.told.last())
        }

    @Test
    fun a_device_found_while_the_core_is_told_who_is_here_is_not_missed() =
        test {
            val world = World(this)
            // NsdManager answers on its own thread, at any moment: here, as
            // the look tells the core that nobody is here yet.
            world.core.meanwhile = {
                world.core.meanwhile = {}
                world.browse.find("mac")
            }
            world.open()
            assertEquals(listOf("mac"), world.core.synced)
        }

    @Test
    fun a_device_here_due_within_two_minutes_is_waited_for_past_the_30_seconds_one_due_later_is_not() =
        test {
            val start = testScheduler.currentTime
            // The 2 minutes between syncs with one device: a change made a
            // minute after a sync goes a minute later.
            val dueIn = mapOf("mac" to 60_000L, "pc" to 10 * 60_000L)
            val world = World(this)
            world.core.next = { core ->
                val now = testScheduler.currentTime - start
                core.present.filter { it !in core.synced }.minByOrNull { dueIn.getValue(it) }?.let { key ->
                    val due = dueIn.getValue(key)
                    if (now >= due) AutoNext.Sync(key) else AutoNext.At((due - now).toULong())
                } ?: AutoNext.Idle
            }
            world.open()
            world.browse.find("mac", "pc")
            advanceTimeBy(AutoSync.WINDOW_MS + 1)
            assertTrue("still looking: the Mac is due in half a minute", world.browse.looking)
            assertEquals(emptyList<String>(), world.core.synced)
            advanceTimeBy(30_000)
            assertEquals(listOf("mac"), world.core.synced)
            // The PC's time is too far off to keep looking for.
            advanceTimeBy(AutoSync.WAIT_MS)
            assertFalse(world.browse.looking)
            assertEquals(listOf("mac"), world.core.synced)
        }

    @Test
    fun a_change_made_while_it_looks_is_asked_about_and_looked_on_for() =
        test {
            val world = World(this)
            // Nothing is due until the change.
            world.core.next = { core ->
                core.present.firstOrNull { "changed" in core.told && it !in core.synced }?.let { AutoNext.Sync(it) } ?: AutoNext.Idle
            }
            world.open()
            world.browse.find("mac")
            advanceTimeBy(AutoSync.WINDOW_MS - AutoSync.QUIET_MS - 5_000)
            world.auto.changed()
            // Its quiet time ends after the look's 30 seconds would have.
            advanceTimeBy(AutoSync.QUIET_MS + 1)
            assertTrue(world.browse.looking)
            assertEquals(listOf("mac"), world.core.synced)
            assertEquals("one look all along", 1, world.browse.starts)
        }

    @Test
    fun a_trigger_as_a_look_ends_has_it_look_again_at_once() =
        test {
            val world = World(this)
            world.open()
            advanceTimeBy(AutoSync.WINDOW_MS - 1)
            var calls = 0
            world.core.meanwhile = {
                // The second: the look's end, telling the core nobody is here.
                if (++calls == 2) {
                    world.core.meanwhile = {}
                    world.auto.changed()
                    world.auto.foreground()
                }
            }
            advanceTimeBy(2)
            assertEquals(2, world.browse.starts)
            assertTrue(world.browse.looking)
        }

    @Test
    fun nothing_while_the_switch_is_off_the_app_away_or_the_vault_locked() =
        test {
            val off = World(this, on = false)
            off.open()
            off.auto.changed()
            advanceTimeBy(AutoSync.QUIET_MS + 1)
            assertEquals(0, off.browse.starts)
            assertFalse("no change is told the core while off", "changed" in off.core.told)

            val away = World(this)
            away.auto.unlocked()
            away.auto.changed()
            advanceTimeBy(AutoSync.QUIET_MS + 1)
            assertEquals(0, away.browse.starts)

            val locked = World(this)
            locked.auto.foreground()
            advanceTimeBy(AutoSync.AGAIN_MS + 1)
            locked.auto.foreground()
            assertEquals(0, locked.browse.starts)
        }

    @Test
    fun the_local_network_not_allowed_it_never_looks_and_never_asks() =
        test {
            val world = World(this, granted = false)
            world.open()
            assertEquals(0, world.browse.starts)
        }

    @Test
    fun coming_to_the_front_looks_again_only_after_two_minutes_or_a_change() =
        test {
            val world = World(this)
            world.open()
            advanceTimeBy(AutoSync.WINDOW_MS + 1)
            assertEquals(1, world.browse.starts)

            // Back and forth between apps: no look each time.
            world.auto.background()
            world.auto.foreground()
            assertEquals(1, world.browse.starts)
            advanceTimeBy(AutoSync.AGAIN_MS)
            world.auto.background()
            world.auto.foreground()
            assertEquals(2, world.browse.starts)
            advanceTimeBy(AutoSync.WINDOW_MS + 1)

            // A change whose look the trip away cut off goes when it is back.
            world.auto.changed()
            world.auto.background()
            advanceTimeBy(AutoSync.QUIET_MS + 1)
            assertEquals(2, world.browse.starts)
            world.auto.foreground()
            assertEquals(3, world.browse.starts)
        }

    @Test
    fun a_look_cut_short_has_the_next_front_look_again() =
        test {
            val world = World(this)
            world.open()
            // Left two seconds in: that look didn't count.
            advanceTimeBy(2_000)
            world.auto.background()
            assertFalse(world.browse.looking)
            world.auto.foreground()
            assertEquals(2, world.browse.starts)
        }

    @Test
    fun a_change_here_is_told_the_core_and_looks_once_it_has_been_quiet() =
        test {
            val world = World(this)
            world.open()
            advanceTimeBy(AutoSync.WINDOW_MS + 1)
            world.auto.changed()
            assertEquals("changed", world.core.told.last())
            // Edits keep pushing it back.
            advanceTimeBy(AutoSync.QUIET_MS - 1)
            world.auto.changed()
            advanceTimeBy(AutoSync.QUIET_MS - 1)
            assertEquals(1, world.browse.starts)
            advanceTimeBy(2)
            assertEquals(2, world.browse.starts)
        }

    @Test
    fun turning_the_switch_on_tells_the_core_the_user_did_and_starts_nothing() =
        test {
            val world = World(this, on = false)
            world.open()
            world.auto.setOn(true)
            assertTrue(world.setting.autoSync)
            assertTrue(world.auto.on.value)
            assertEquals("on=true byUser=true", world.core.told.last())
            assertEquals(0, world.browse.starts)
        }

    @Test
    fun a_lock_stops_looking_and_the_sync_it_runs_and_keeps_what_was_due() =
        test {
            val world = World(this, io = StandardTestDispatcher(testScheduler))
            world.core.sync = { SyncEnd.Failed(null, Failure.VAULT_LOCKED) }
            // The sync runs; the vault locks meanwhile.
            var goesOn = true
            world.core.during = { ui ->
                world.auto.locked()
                goesOn = ui.takesAuto()
            }
            world.open()
            world.browse.find("mac")
            runCurrent()
            assertEquals(listOf("mac"), world.core.synced)
            assertEquals(1, world.core.cancelled)
            // Asked once the sync has the turn, the app says it doesn't go on.
            assertFalse(goesOn)
            assertFalse(world.browse.looking)
            assertEquals("present=", world.core.told.last())
            // Not switched off: nothing the core keeps due is dropped.
            assertFalse(world.core.told.any { it.startsWith("on=false") })
            // Locked: no look, and no computer's automatic sync is taken.
            world.auto.foreground()
            world.auto.changed()
            advanceTimeBy(AutoSync.QUIET_MS + 1)
            assertEquals(1, world.browse.starts)
            assertFalse(world.auto.takes())
            // The unlock looks again.
            world.auto.unlocked()
            assertEquals(2, world.browse.starts)
        }

    @Test
    fun leaving_the_app_stops_the_sync_it_runs() =
        test {
            val world = World(this, io = StandardTestDispatcher(testScheduler))
            world.core.sync = { SyncEnd.Failed(null, Failure.CANCELLED) }
            val goesOn = mutableListOf<Boolean>()
            world.core.during = { ui ->
                goesOn += ui.takesAuto()
                world.auto.background()
                goesOn += ui.takesAuto()
            }
            world.open()
            world.browse.find("mac")
            runCurrent()
            assertEquals(listOf("mac"), world.core.synced)
            assertEquals(1, world.core.cancelled)
            assertFalse(world.browse.looking)
            // The core asks once the sync has the phone's turn, as a cancel
            // before it is lost: the app says whether it still takes it.
            assertEquals(listOf(true, false), goesOn)
        }

    @Test
    fun a_sync_stopped_before_it_begins_never_begins() =
        test {
            val world = World(this, io = StandardTestDispatcher(testScheduler))
            world.open()
            world.browse.find("mac")
            // Due, and handed to the core's thread, which hasn't got to it:
            // the app leaves the screen.
            world.auto.background()
            runCurrent()
            assertEquals(emptyList<String>(), world.core.synced)
            assertTrue(world.notices.isEmpty())
            assertFalse(world.browse.looking)
        }

    @Test
    fun what_the_user_looks_at_holds_automatic_syncs_and_looks_again_after() =
        test {
            val world = World(this)
            world.auto.hold(Hold.UNDO, true)
            world.open()
            assertEquals(0, world.browse.starts)
            assertFalse(world.auto.takes())
            world.auto.hold(Hold.UNDO, false)
            assertEquals(1, world.browse.starts)
            assertTrue(world.auto.takes())

            // Held while it looks: nothing is synced, and it looks again after.
            world.auto.hold(Hold.SYNC, true)
            world.browse.find("mac")
            assertEquals(emptyList<String>(), world.core.synced)
            advanceTimeBy(AutoSync.WINDOW_MS + 1)
            world.auto.hold(Hold.SYNC, false)
            assertEquals(2, world.browse.starts)
            world.browse.find("mac")
            assertEquals(listOf("mac"), world.core.synced)
        }

    @Test
    fun a_code_being_scanned_stops_the_sync_running() =
        test {
            val world = World(this, io = StandardTestDispatcher(testScheduler))
            world.core.sync = { SyncEnd.Failed(null, Failure.CANCELLED) }
            var goesOn = true
            world.core.during = { ui ->
                world.auto.hold(Hold.CODE, true)
                goesOn = ui.takesAuto()
            }
            world.open()
            world.browse.find("mac")
            runCurrent()
            assertEquals(listOf("mac"), world.core.synced)
            assertEquals(1, world.core.cancelled)
            assertFalse(goesOn)
        }

    @Test
    fun a_code_being_scanned_stops_a_computers_automatic_sync_too() =
        test {
            val world = World(this, io = StandardTestDispatcher(testScheduler))
            world.open()
            assertTrue(world.auto.answer())
            world.auto.hold(Hold.CODE, true)
            runCurrent()
            assertEquals(1, world.core.cancelled)
            // Ended: a code being scanned again stops nothing.
            world.auto.hold(Hold.CODE, false)
            world.auto.heard(SyncEnd.Failed(null, Failure.CANCELLED))
            world.auto.hold(Hold.CODE, true)
            runCurrent()
            assertEquals(1, world.core.cancelled)
        }

    @Test
    fun a_sync_by_hand_waits_for_an_automatic_one_and_stops_it_after_two_minutes() =
        test {
            val world = World(this)
            world.open()
            val busy = SyncEnd.Failed(null, Failure.BUSY)
            var tries = 0
            // Free after a few tries: it waited, and nothing was stopped.
            val end =
                world.auto.take(busy = { it == busy }) {
                    // No automatic sync takes the turn meanwhile.
                    assertFalse(world.auto.takes())
                    if (++tries < 4) busy else synced()
                }
            assertEquals(synced(), end)
            assertEquals(0, world.core.cancelled)
            assertTrue("held only while it waits", world.auto.takes())

            // Never free: stopped after two minutes, busy past 15 seconds more.
            tries = 0
            val last = world.auto.take(busy = { it == busy }) { busy.also { tries++ } }
            assertEquals(busy, last)
            assertEquals(1, world.core.cancelled)
            assertTrue(tries > 1)
        }

    @Test
    fun a_sync_that_changed_something_here_says_so_with_undo_and_the_screens_read_again() =
        test {
            val world = World(this)
            world.core.sync = { synced(report(logins = 2u, record = "r1")) }
            world.open()
            world.browse.find("mac")
            assertEquals(listOf<AutoNotice>(AutoNotice.Synced("MacBook Pro", 2, "r1")), world.notices)
            assertEquals(1, world.changedScreens)
        }

    @Test
    fun what_waits_is_told_once_until_the_next_unlock_and_nothing_else_is() =
        test {
            val world = World(this)
            world.core.next = { core -> core.present.firstOrNull()?.let { AutoNext.Sync(it) } ?: AutoNext.Idle }
            var syncs = 0
            world.core.sync = {
                world.browse.find()
                if (++syncs > 2) synced() else synced(report(deferred = 3u))
            }
            world.open()
            world.browse.find("mac")
            world.browse.find("mac")
            world.browse.find("mac")
            assertEquals(listOf<AutoNotice>(AutoNotice.Waits("MacBook Pro")), world.notices)
            assertEquals(0, world.changedScreens)

            // A computer's automatic sync, after the next unlock.
            world.auto.locked()
            world.auto.unlocked()
            world.auto.heard(synced(report(deferred = 1u)))
            assertEquals(2, world.notices.size)
        }

    @Test
    fun the_rows_hear_of_every_automatic_sync_that_ended() =
        test {
            val world = World(this)
            val ended = mutableListOf<Unit>()
            backgroundScope.launch(world.dispatcher) { world.auto.ended.toList(ended) }
            world.auto.heard(SyncEnd.Failed("MacBook Pro", Failure.PEER_LEFT))
            runCurrent()
            assertEquals(1, ended.size)
        }

    @Test
    fun a_question_about_a_lost_device_is_told_of_once_until_the_vault_locks() =
        test {
            val world = World(this)
            fun known(key: String, name: String) = DeviceKnown(key, name, null, false, "2026-12-01T10:00:00Z", null, false)
            val (mac, laptop, pc) = Triple(known("mac", "MacBook Pro"), known("laptop", "Laptop"), known("pc", "ThinkPad"))
            world.core.questions = listOf(LossQuestion(device = laptop, by = mac))
            world.core.sync = { SyncEnd.Failed("Laptop", Failure.LOSS_ASKED) }
            world.open()
            // The sync was with the one said to be lost: it isn't the one that says so.
            world.browse.find("laptop")
            assertEquals(listOf(AutoNotice.Asks("MacBook Pro", "Laptop")), world.notices.toList())
            // An automatic sync with the other ends on the same question: said already.
            world.auto.heard(SyncEnd.Failed("MacBook Pro", Failure.LOSS_ASKED))
            // One that asks there, or fails, says nothing here.
            world.auto.heard(SyncEnd.Failed("ThinkPad", Failure.PEER_LOSS_ASKED))
            world.auto.heard(SyncEnd.Failed("ThinkPad", Failure.TIMED_OUT))
            assertEquals(1, world.notices.size)
            world.auto.locked()
            world.auto.unlocked()
            world.auto.heard(SyncEnd.Failed("MacBook Pro", Failure.LOSS_ASKED))
            assertEquals(2, world.notices.size)
            // Another question is told of at once.
            world.core.questions += LossQuestion(device = pc, by = mac)
            world.auto.heard(SyncEnd.Failed("ThinkPad", Failure.LOSS_ASKED))
            assertEquals(AutoNotice.Asks("MacBook Pro", "ThinkPad"), world.notices.last())
            assertEquals(3, world.notices.size)
            // Answered, then marked lost there once more: a new question.
            world.auto.answered(setOf("pc", "mac"))
            world.auto.heard(SyncEnd.Failed("ThinkPad", Failure.LOSS_ASKED))
            assertEquals(4, world.notices.size)
        }
}
