package dev.sshkeymanager.android.devices

import dev.sshkeymanager.android.MainDispatcherRule
import dev.sshkeymanager.android.core.Counts
import dev.sshkeymanager.android.core.Failure
import dev.sshkeymanager.android.core.FoundDevice
import dev.sshkeymanager.android.core.FoundService
import dev.sshkeymanager.android.core.LocalNetwork
import dev.sshkeymanager.android.core.MyDevice
import dev.sshkeymanager.android.core.RiskyHost
import dev.sshkeymanager.android.core.SyncChoices
import dev.sshkeymanager.android.core.SyncEnd
import dev.sshkeymanager.android.core.SyncReport
import dev.sshkeymanager.android.core.SyncReview
import dev.sshkeymanager.android.core.SyncUi
import dev.sshkeymanager.android.core.ThereReport
import dev.sshkeymanager.android.ui.toCount
import dev.sshkeymanager.android.device.Networks
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class DevicesTest {
    @get:Rule val main = MainDispatcherRule()

    private class Home(var wifi: Boolean = true) : Networks {
        override fun current() = listOf(LocalNetwork("192.168.1.40", 24u))

        override fun onLocalNetwork() = wifi
    }

    private val mac = MyDevice("mac", "MacBook Pro", `this` = false, phone = false, lastSync = null, learnedFrom = null)
    private val me = MyDevice("me", "Galaxy A56", `this` = true, phone = true, lastSync = null, learnedFrom = null)

    private val report =
        SyncReport(
            hosts = Counts(1u, 0u, 0u),
            keysAdded = 0u,
            keysDiffer = emptyList(),
            devicesAdded = emptyList(),
            deferred = 0u,
            deferredThere = 0u,
            conflicts = 0u,
            failed = 0u,
            logins = Counts(2u, 1u, 0u),
            environments = Counts(0u, 0u, 0u),
            shared = Counts(0u, 0u, 0u),
            folders = Counts(0u, 0u, 0u),
            vaultNotSynced = null,
            there = ThereReport(
                hosts = Counts(0u, 0u, 0u),
                keysAdded = 0u,
                logins = Counts(0u, 0u, 0u),
                environments = Counts(0u, 0u, 0u),
                shared = Counts(0u, 0u, 0u),
                folders = Counts(0u, 0u, 0u),
            ),
            record = null,
        )

    private val review =
        SyncReview(
            hostConflicts = emptyList(),
            riskyHosts = listOf(RiskyHost("jump", listOf("ProxyCommand nc %h %p"))),
            hostDeletions = emptyList(),
            vaultConflicts = emptyList(),
            riskyVault = emptyList(),
            vaultDeletions = emptyList(),
        )

    private val choices = SyncChoices(emptyList(), emptyList(), listOf("jump"), emptyList(), false, emptyList(), emptyList(), emptyList(), emptyList())

    private class FakeDiscovery(private val registers: Boolean = true) : Discovery {
        var onChange: ((List<FoundService>) -> Unit)? = null
        val announced = mutableListOf<Pair<String, Int>>()
        @Volatile var announces = 0
        var withdrawn = 0
        var stopped = 0
        var started = 0

        override fun start(onChange: (List<FoundService>) -> Unit, onDenied: () -> Unit) {
            started++
            this.onChange = onChange
        }

        override fun stop() {
            stopped++
        }

        @Synchronized
        override fun announce(name: String, port: Int, onResult: (Boolean) -> Unit) {
            announces++
            announced += name to port
            onResult(registers)
        }

        @Synchronized
        override fun withdraw() {
            withdrawn++
            announced.clear()
        }
    }

    private open inner class FakeSync(private val script: (SyncUi) -> SyncEnd) : SyncBridge {
        @Volatile var listening = false
        var cancelled = 0
        var renamed: String? = null
        var devices = listOf(me, mac)
        val retired = AtomicInteger()
        val published = AtomicInteger()

        /** What a computer that connects talks to. */
        @Volatile var incoming: SyncUi? = null

        /** The `here` of each read of the rows. */
        val asked = CopyOnWriteArrayList<List<String>>()

        override fun myDevices(here: List<String>): List<MyDevice> {
            asked += here
            return devices
        }

        override fun presenceName() = "0011223344556677"

        override fun recognize(services: List<FoundService>, networks: List<LocalNetwork>) =
            services.filter { it.name == "mac-presence" }.map { FoundDevice("mac", listOf("192.168.1.24:${it.port}")) }

        override fun sync(device: FoundDevice, ui: SyncUi) = script(ui)

        override fun listen(networks: List<LocalNetwork>, ui: SyncUi): Int {
            listening = true
            incoming = ui
            return 4000
        }

        override fun stopListening() {
            listening = false
        }

        override fun cancel() {
            cancelled++
        }

        override fun syncValue(item: String, field: String, theirs: Boolean) = if (theirs) "there" else "here"

        override fun retireOld() {
            retired.incrementAndGet()
        }

        override fun publishKey() {
            published.incrementAndGet()
        }

        override fun rename(name: String): String {
            renamed = name
            devices = devices.map { if (it.`this`) it.copy(name = name) else it }
            return name
        }
    }

    private fun model(
        bridge: SyncBridge,
        discovery: Discovery,
        uses: AtomicInteger = AtomicInteger(),
        access: LocalNetworkAccess = LocalNetworkAccess { true },
        networks: Networks = Home(),
        presenceCheckMs: Long = DevicesViewModel.PRESENCE_CHECK_MS,
        firstSync: FirstSyncWait = FirstSyncWait(),
        firstSyncMs: Long = DevicesViewModel.FIRST_SYNC_MS,
        undone: (String) -> Boolean = { false },
        auto: AutoControl = AutoControl.NONE,
    ) = DevicesViewModel(
        bridge,
        discovery,
        networks,
        access,
        onUse = { uses.incrementAndGet() },
        onChanged = {},
        io = Dispatchers.IO,
        keepAwakeMs = 20,
        presenceCheckMs = presenceCheckMs,
        firstSync = firstSync,
        firstSyncMs = firstSyncMs,
        undone = undone,
        auto = auto,
    )

    /** Automatic syncs, as the screen sees them. */
    private class FakeAuto(on: Boolean = false) : AutoControl {
        override val on = MutableStateFlow(on)
        val endings = MutableSharedFlow<Unit>(extraBufferCapacity = 4)
        override val ended: Flow<Unit> = endings
        val holds = CopyOnWriteArrayList<Pair<Hold, Boolean>>()
        val heard = CopyOnWriteArrayList<SyncEnd>()
        val reachable = CopyOnWriteArrayList<Boolean>()
        @Volatile var takes = true

        /** Until done, what the user started waits as for an automatic sync that never ends. */
        var turn: CompletableDeferred<Unit>? = null

        override fun setOn(on: Boolean) {
            this.on.value = on
        }

        override fun hold(hold: Hold, held: Boolean) {
            holds += hold to held
        }

        override fun answer() = takes

        override fun heard(end: SyncEnd) {
            heard += end
        }

        override fun reachable(reachable: Boolean) {
            this.reachable += reachable
        }

        override suspend fun <T> take(busy: (T) -> Boolean, work: suspend () -> T): T {
            turn?.await()
            repeat(10) {
                val result = work()
                if (!busy(result)) return result
            }
            error("still busy")
        }
    }

    /** On screen, once it is reachable and has its list: the work [DevicesViewModel.show] starts is done. */
    private suspend fun DevicesViewModel.showAndSettle() {
        show()
        reaches { it.reachable && it.devices.isNotEmpty() }
    }

    /** Waits in real time: the core's thread is a real one, which the test's virtual clock doesn't wait for. */
    private suspend fun DevicesViewModel.reaches(predicate: (DevicesState) -> Boolean): DevicesState =
        withContext(Dispatchers.Default) { withTimeout(5_000) { uiState.first(predicate) } }

    /** Waits in real time until `condition` holds: what runs on the main thread may come after the test's next step. */
    private suspend fun eventually(condition: () -> Boolean) =
        withContext(Dispatchers.Default) { withTimeout(5_000) { while (!condition()) delay(10) } }

    private suspend fun DevicesViewModel.findMac(discovery: FakeDiscovery) {
        discovery.onChange!!(listOf(FoundService("mac-presence", listOf("192.168.1.24"), 5000u, "2")))
        reaches { it.found.isNotEmpty() }
    }

    @Test
    fun `on screen the phone is found and finds the user's devices, off screen neither`() =
        runTest(main.dispatcher) {
            val discovery = FakeDiscovery()
            val bridge = FakeSync { error("not reached") }
            val model = model(bridge, discovery)
            model.show()
            model.reaches { it.reachable }
            assertEquals(listOf("0011223344556677" to 4000), discovery.announced)
            assertTrue(bridge.listening)
            assertEquals(listOf(me, mac), model.reaches { it.devices.isNotEmpty() }.devices)
            assertTrue(model.uiState.value.added)
            discovery.onChange!!(
                listOf(
                    FoundService("mac-presence", listOf("192.168.1.24"), 5000u, "2"),
                    FoundService("someone-else", listOf("192.168.1.30"), 5000u, "2"),
                ),
            )
            assertEquals(setOf("mac"), model.reaches { it.found.isNotEmpty() }.found.keys)

            model.hide()
            assertFalse(bridge.listening)
            assertFalse(model.uiState.value.reachable)
            assertTrue(model.uiState.value.found.isEmpty())
            assertEquals(1, discovery.stopped)
            assertTrue(discovery.withdrawn >= 1)
        }

    @Test
    fun `a sync the phone starts asks its user, then says what it did`() =
        runTest(main.dispatcher) {
            var decided: SyncChoices? = null
            var allowed: Boolean? = null
            val bridge =
                FakeSync { ui ->
                    ui.started("MacBook Pro", false)
                    decided = ui.decide("MacBook Pro", review)
                    allowed = ui.allowRiskyHosts("MacBook Pro", review.riskyHosts)
                    SyncEnd.Synced("MacBook Pro", report, "key of MacBook Pro")
                }
            val discovery = FakeDiscovery()
            val uses = AtomicInteger()
            val model = model(bridge, discovery, uses)
            model.showAndSettle()
            model.findMac(discovery)
            model.sync("mac")
            val asked = model.reaches { it.sync is SyncState.Review }.sync as SyncState.Review
            assertEquals(review, asked.review)
            model.decide(choices)
            model.reaches { it.sync is SyncState.AskHosts }
            model.allowHosts(true)
            val done = model.reaches { it.sync is SyncState.Done }.sync as SyncState.Done
            assertEquals(report, done.report)
            assertEquals(listOf("jump"), decided?.apply)
            assertEquals(true, allowed)
            model.dismiss()
            assertEquals(SyncState.Idle, model.uiState.value.sync)
            model.hide()
        }

    @Test
    fun `an answer goes to the question asked, never to one of a sync that ended`() =
        runTest(main.dispatcher) {
            // The first sync asks on a thread of its own, as the core does,
            // and ends (the computer left) while its review waits.
            val stale = CompletableFuture<SyncChoices?>()
            val asked = CountDownLatch(1)
            var second: SyncChoices? = null
            var round = 0
            val bridge =
                FakeSync { ui ->
                    round++
                    if (round == 1) {
                        Thread {
                            asked.countDown()
                            stale.complete(ui.decide("MacBook Pro", review))
                        }.start()
                        asked.await(5, TimeUnit.SECONDS)
                        Thread.sleep(100)
                        SyncEnd.Failed("MacBook Pro", Failure.PEER_LEFT)
                    } else {
                        second = ui.decide("MacBook Pro", review)
                        SyncEnd.Synced("MacBook Pro", report, "key of MacBook Pro")
                    }
                }
            val discovery = FakeDiscovery()
            val model = model(bridge, discovery)
            model.showAndSettle()
            model.findMac(discovery)
            model.sync("mac")
            model.reaches { it.sync is SyncState.Failed }
            // The stale question was answered "no" when its sync ended.
            assertNull(withContext(Dispatchers.Default) { stale.get(5, TimeUnit.SECONDS) })

            model.dismiss()
            model.sync("mac")
            model.reaches { it.sync is SyncState.Review }
            model.decide(choices)
            model.reaches { it.sync is SyncState.Done }
            assertEquals(choices, second)
            model.hide()
        }

    @Test
    fun `a sync keeps the vault from locking until it ends, however long it waits`() =
        runTest(main.dispatcher) {
            val bridge =
                FakeSync { ui ->
                    ui.decide("MacBook Pro", review)
                    SyncEnd.Synced("MacBook Pro", report, "key of MacBook Pro")
                }
            val discovery = FakeDiscovery()
            val uses = AtomicInteger()
            val model = model(bridge, discovery, uses)
            model.showAndSettle()
            model.findMac(discovery)
            model.sync("mac")
            model.reaches { it.sync is SyncState.Review }
            // The user takes their time: the sync counts as use meanwhile.
            val before = uses.get()
            withContext(Dispatchers.Default) { Thread.sleep(300) }
            assertTrue("used ${uses.get() - before} times", uses.get() - before >= 5)
            model.decide(choices)
            model.reaches { it.sync is SyncState.Done }
            // Over: no more.
            withContext(Dispatchers.Default) { Thread.sleep(100) }
            val after = uses.get()
            withContext(Dispatchers.Default) { Thread.sleep(200) }
            assertEquals(after, uses.get())
            model.hide()
        }

    @Test
    fun `cancelling a review cancels the sync`() =
        runTest(main.dispatcher) {
            val bridge =
                FakeSync { ui ->
                    if (ui.decide("MacBook Pro", review) == null) {
                        SyncEnd.Failed("MacBook Pro", Failure.CANCELLED)
                    } else {
                        SyncEnd.Synced("MacBook Pro", report, "key of MacBook Pro")
                    }
                }
            val discovery = FakeDiscovery()
            val model = model(bridge, discovery)
            model.showAndSettle()
            model.findMac(discovery)
            model.sync("mac")
            model.reaches { it.sync is SyncState.Review }
            model.decide(null)
            model.reaches { it.sync == SyncState.Idle }
            model.hide()
        }

    @Test
    fun `leaving the screen wins over listening that was still starting`() =
        runTest(main.dispatcher) {
            val listenCalled = CountDownLatch(1)
            val release = CountDownLatch(1)
            val stops = AtomicInteger()
            val bridge =
                object : FakeSync({ error("not reached") }) {
                    override fun listen(networks: List<LocalNetwork>, ui: SyncUi): Int {
                        listenCalled.countDown()
                        release.await(5, TimeUnit.SECONDS)
                        listening = true
                        return 4000
                    }

                    override fun stopListening() {
                        stops.incrementAndGet()
                        listening = false
                    }
                }
            val discovery = FakeDiscovery()
            val model = model(bridge, discovery)
            model.show()
            withContext(Dispatchers.Default) { assertTrue(listenCalled.await(5, TimeUnit.SECONDS)) }
            model.hide()
            release.countDown()
            // What started after the screen left is closed again, and
            // nothing is announced.
            withContext(Dispatchers.Default) {
                withTimeout(5_000) { while (stops.get() < 2) Thread.sleep(10) }
                Thread.sleep(100)
            }
            assertFalse(bridge.listening)
            assertTrue(discovery.announced.isEmpty())
            assertFalse(model.uiState.value.reachable)
        }

    @Test
    fun `the local network is asked for first, and settings offered once refused`() =
        runTest(main.dispatcher) {
            var granted = false
            val discovery = FakeDiscovery()
            val bridge = FakeSync { error("not reached") }
            val model = model(bridge, discovery, access = { granted })
            model.show()
            assertTrue(model.uiState.value.needsPermission)
            assertEquals(0, discovery.started)
            assertFalse(bridge.listening)

            model.permissionAnswered(false)
            assertTrue(model.uiState.value.denied)
            assertFalse(model.uiState.value.needsPermission)

            // Allowed later in the settings: back on screen, it looks.
            granted = true
            model.hide()
            model.show()
            assertFalse(model.uiState.value.denied)
            assertEquals(1, discovery.started)
            model.reaches { it.reachable }
            model.hide()

            // Allowed at once.
            granted = false
            val asked = model(FakeSync { error("not reached") }, FakeDiscovery(), access = { granted })
            asked.show()
            granted = true
            asked.permissionAnswered(true)
            asked.reaches { it.reachable && !it.needsPermission && !it.denied }
            asked.hide()
        }

    @Test
    fun `reachable only once Android registered the announcement, tried again if it refused`() =
        runTest(main.dispatcher) {
            val refuses = FakeDiscovery(registers = false)
            val model = model(FakeSync { error("not reached") }, refuses, presenceCheckMs = 50)
            model.show()
            withContext(Dispatchers.Default) {
                withTimeout(5_000) { while (refuses.announces < 3) Thread.sleep(10) }
            }
            assertFalse(model.uiState.value.reachable)
            model.hide()
        }

    @Test
    fun `a phone that isn't one of the user's devices is told so, and not on Wi-Fi either`() =
        runTest(main.dispatcher) {
            val bridge = FakeSync { error("not reached") }
            bridge.devices = listOf(mac)
            val model = model(bridge, FakeDiscovery(), networks = Home(wifi = false))
            model.show()
            val state = model.reaches { it.loaded }
            assertFalse(state.added)
            assertFalse(state.onLocalNetwork)
            model.hide()
        }

    @Test
    fun `renaming the phone shows the new name`() =
        runTest(main.dispatcher) {
            val bridge = FakeSync { error("not reached") }
            val model = model(bridge, FakeDiscovery())
            model.showAndSettle()
            model.rename("Work phone")
            model.reaches { state -> state.devices.any { it.`this` && it.name == "Work phone" } }
            assertEquals("Work phone", bridge.renamed)
            model.hide()
        }

    @Test
    fun `a device not found can't be synced with`() =
        runTest(main.dispatcher) {
            val model = model(FakeSync { error("not reached") }, FakeDiscovery())
            model.sync("mac")
            assertEquals(SyncState.Idle, model.uiState.value.sync)
        }

    @Test
    fun `a device key that can't be read crashes nothing, off a sync too`() =
        runTest(main.dispatcher) {
            val unreadable = java.security.KeyStoreException("keystore is busy")
            val bridge =
                object : FakeSync({ throw unreadable }) {
                    override fun myDevices(here: List<String>): List<MyDevice> = throw unreadable

                    override fun presenceName(): String = throw unreadable

                    override fun recognize(services: List<FoundService>, networks: List<LocalNetwork>): List<FoundDevice> =
                        throw unreadable

                    override fun listen(networks: List<LocalNetwork>, ui: SyncUi): Int = throw unreadable

                    override fun stopListening() = throw unreadable

                    override fun cancel() = throw unreadable
                }
            val discovery = FakeDiscovery()
            val model = model(bridge, discovery)
            model.show()
            assertEquals("keystore is busy", model.reaches { it.keyProblem != null }.keyProblem)
            // One of the user's computers is announced: NsdManager's thread.
            discovery.onChange!!(listOf(FoundService("mac-presence", listOf("192.168.1.24"), 5000u, "2")))
            assertTrue(model.uiState.value.found.isEmpty())
            model.cancel()
            model.hide()
        }

    @Test
    fun `a sync begun as another ends keeps the screen, and the vault awake`() =
        runTest(main.dispatcher) {
            lateinit var bridge: FakeSync
            bridge =
                FakeSync { _ ->
                    // The computer connects as soon as this sync's turn is over.
                    bridge.incoming!!.started("Mac mini", true)
                    SyncEnd.Synced("MacBook Pro", report, "key of MacBook Pro")
                }
            val discovery = FakeDiscovery()
            val uses = AtomicInteger()
            val model = model(bridge, discovery, uses)
            model.showAndSettle()
            model.findMac(discovery)
            model.sync("mac")
            withContext(Dispatchers.Default) { Thread.sleep(300) }
            assertEquals(SyncState.Running("Mac mini", true), model.uiState.value.sync)
            // The incoming sync still counts as use.
            val before = uses.get()
            withContext(Dispatchers.Default) { Thread.sleep(200) }
            assertTrue(uses.get() > before)
            bridge.incoming!!.ended(SyncEnd.Synced("Mac mini", report, "key of Mac mini"))
            assertEquals("Mac mini", (model.reaches { it.sync is SyncState.Done }.sync as SyncState.Done).peer)
            model.hide()
        }

    @Test
    fun `the summary offers no Undo once its sync is undone`() =
        runTest(main.dispatcher) {
            val recorded = report.copy(record = "r1")
            val bridge = FakeSync { SyncEnd.Synced("MacBook Pro", recorded, "key of MacBook Pro") }
            val discovery = FakeDiscovery()
            val undone = AtomicBoolean(false)
            val model = model(bridge, discovery, undone = { it == "r1" && undone.get() })
            model.showAndSettle()
            model.findMac(discovery)
            model.sync("mac")
            val done = model.reaches { it.sync is SyncState.Done }.sync as SyncState.Done
            assertEquals("r1", done.report.record)
            // Back on screen after an Undo of it in part: still offered.
            model.hide()
            model.showAndSettle()
            assertEquals("r1", (model.uiState.value.sync as SyncState.Done).report.record)
            // Undone: the summary stays, without its Undo.
            model.hide()
            undone.set(true)
            model.show()
            val after = model.reaches { (it.sync as? SyncState.Done)?.report?.record == null }.sync as SyncState.Done
            assertEquals(recorded.copy(record = null), after.report)
            model.hide()
        }

    @Test
    fun `a second tap on Go on answers nothing else`() =
        runTest(main.dispatcher) {
            var hostsAnswer: Boolean? = null
            val bridge =
                FakeSync { ui ->
                    ui.decide("MacBook Pro", review)
                    hostsAnswer = ui.allowRiskyHosts("MacBook Pro", review.riskyHosts)
                    SyncEnd.Synced("MacBook Pro", report, "key of MacBook Pro")
                }
            val discovery = FakeDiscovery()
            val model = model(bridge, discovery)
            model.showAndSettle()
            model.findMac(discovery)
            model.sync("mac")
            model.reaches { it.sync is SyncState.Review }
            model.decide(choices)
            model.reaches { it.sync is SyncState.AskHosts }
            model.decide(choices)
            model.allowVariables(true)
            withContext(Dispatchers.Default) { Thread.sleep(200) }
            assertTrue(model.uiState.value.sync is SyncState.AskHosts)
            model.allowHosts(false)
            model.reaches { it.sync is SyncState.Done }
            assertEquals(false, hostsAnswer)
            model.hide()
        }

    @Test
    fun `old records are retired once this phone is one of the user's devices`() =
        runTest(main.dispatcher) {
            val added = FakeSync { error("not reached") }
            val model = model(added, FakeDiscovery())
            model.showAndSettle()
            assertTrue(added.retired.get() >= 1)
            // And its SSH key goes into its record, for the computers to offer.
            assertTrue(added.published.get() >= 1)
            model.hide()

            val notYet = FakeSync { error("not reached") }
            notYet.devices = listOf(mac)
            val other = model(notYet, FakeDiscovery())
            other.show()
            other.reaches { it.loaded }
            assertEquals(0, notYet.retired.get())
            assertEquals(0, notYet.published.get())
            other.hide()
        }

    @Test
    fun `after giving the vault the phone waits for the new computer's sync, until it came, Stop, or leaving`() =
        runTest(main.dispatcher) {
            val wait = FirstSyncWait()
            val bridge = FakeSync { error("not reached") }
            val model = model(bridge, FakeDiscovery(), firstSync = wait)
            model.showAndSettle()
            wait.expect("key of Mac mini", "Mac mini")
            model.reaches { it.waitingFor == "Mac mini" }
            // The screen going off and on again doesn't end it.
            model.hide()
            model.show()
            assertEquals("Mac mini", model.uiState.value.waitingFor)
            // Another device that goes by the same name synced: still waiting.
            bridge.incoming!!.started("Mac mini", true)
            bridge.incoming!!.ended(SyncEnd.Synced("Mac mini", report, "key of another Mac mini"))
            model.reaches { it.sync is SyncState.Done }
            assertEquals("Mac mini", model.uiState.value.waitingFor)
            // The new computer synced.
            bridge.incoming!!.started("Mac mini", true)
            bridge.incoming!!.ended(SyncEnd.Synced("Mac mini", report, "key of Mac mini"))
            model.reaches { it.waitingFor == null && it.sync is SyncState.Done }

            wait.expect("key of Mac mini", "Mac mini")
            model.reaches { it.waitingFor == "Mac mini" }
            model.stopWaiting()
            model.reaches { it.waitingFor == null }

            wait.expect("key of Mac mini", "Mac mini")
            model.reaches { it.waitingFor == "Mac mini" }
            model.leave()
            assertEquals(null, wait.computer.value)
        }

    @Test
    fun `a first sync attempt of the new computer that failed is shown with why, and the wait goes on`() =
        runTest(main.dispatcher) {
            val wait = FirstSyncWait()
            val bridge = FakeSync { error("not reached") }
            val model = model(bridge, FakeDiscovery(), firstSync = wait)
            model.showAndSettle()
            wait.expect("key of Mac mini", "Mac mini")
            model.reaches { it.waitingFor == "Mac mini" }
            // The computer's first try broke off: the phone says so, not silent,
            // and keeps waiting for its next one.
            bridge.incoming!!.started("Mac mini", true)
            bridge.incoming!!.ended(SyncEnd.Failed("Mac mini", Failure.BROKEN))
            val failed = model.reaches { it.sync is SyncState.Failed }.sync as SyncState.Failed
            assertEquals(SyncState.Failed("Mac mini", Failure.BROKEN), failed)
            assertEquals("Mac mini", model.uiState.value.waitingFor)
            // Its next one goes through.
            bridge.incoming!!.started("Mac mini", true)
            bridge.incoming!!.ended(SyncEnd.Synced("Mac mini", report, "key of Mac mini"))
            model.reaches { it.waitingFor == null && it.sync is SyncState.Done }
            model.hide()
        }

    @Test
    fun `the wait for a new computer ends when its time is up`() =
        runTest(main.dispatcher) {
            val wait = FirstSyncWait()
            val model = model(FakeSync { error("not reached") }, FakeDiscovery(), firstSync = wait, firstSyncMs = 100)
            model.show()
            wait.expect("key of Mac mini", "Mac mini")
            model.reaches { it.waitingFor == "Mac mini" }
            model.reaches { it.waitingFor == null }
            model.hide()
        }

    @Test
    fun `a computer's automatic sync shows nothing, is no use, and is turned away while a sync shows`() =
        runTest(main.dispatcher) {
            val auto = FakeAuto(on = true)
            val bridge = FakeSync { SyncEnd.Synced("MacBook Pro", report, "key of MacBook Pro") }
            val discovery = FakeDiscovery()
            val uses = AtomicInteger()
            val model = model(bridge, discovery, uses, auto = auto)
            model.showAndSettle()
            val computer = bridge.incoming!!
            assertTrue(computer.takesAuto())
            // Something else holds them: a code scanned, an Undo.
            auto.takes = false
            assertFalse(computer.takesAuto())
            auto.takes = true

            val before = uses.get()
            computer.autoEnded(SyncEnd.Synced("Mac mini", report, "key of Mac mini"))
            assertEquals(listOf<SyncEnd>(SyncEnd.Synced("Mac mini", report, "key of Mac mini")), auto.heard)
            assertEquals(SyncState.Idle, model.uiState.value.sync)
            assertEquals(before, uses.get())

            // A sync's summary on screen: held, and a computer's is hung up on.
            model.findMac(discovery)
            model.sync("mac")
            model.reaches { it.sync is SyncState.Done }
            assertFalse(computer.takesAuto())
            assertEquals(Hold.SYNC to true, auto.holds.first())
            model.dismiss()
            assertTrue(computer.takesAuto())
            eventually { auto.holds.size == 2 }
            assertEquals(listOf(Hold.SYNC to true, Hold.SYNC to false), auto.holds.toList())
            model.hide()
        }

    @Test
    fun `turning automatic sync on asks for the local network, if it isn't allowed`() =
        runTest(main.dispatcher) {
            val auto = FakeAuto()
            var granted = false
            val model = model(FakeSync { error("not reached") }, FakeDiscovery(), access = { granted }, auto = auto)
            assertFalse(model.uiState.value.auto)
            model.show()
            model.permissionAnswered(false)
            assertTrue(model.uiState.value.denied)

            model.setAuto(true)
            assertTrue(auto.on.value)
            assertTrue(model.uiState.value.auto)
            assertTrue(model.uiState.value.needsPermission)
            model.permissionAnswered(false)
            assertTrue(model.uiState.value.auto && model.uiState.value.denied)

            // Allowed: nothing to ask.
            model.setAuto(false)
            granted = true
            model.setAuto(true)
            assertFalse(model.uiState.value.needsPermission)
            model.hide()
        }

    @Test
    fun `a sync by hand waits for an automatic sync in its way, and cancelling stops the wait`() =
        runTest(main.dispatcher) {
            val auto = FakeAuto()
            val tries = AtomicInteger()
            val bridge =
                FakeSync {
                    // This phone's one turn is taken twice, then free.
                    if (tries.incrementAndGet() < 3) {
                        SyncEnd.Failed(null, Failure.BUSY)
                    } else {
                        SyncEnd.Synced("MacBook Pro", report, "key of MacBook Pro")
                    }
                }
            val discovery = FakeDiscovery()
            val model = model(bridge, discovery, auto = auto)
            model.showAndSettle()
            model.findMac(discovery)
            model.sync("mac")
            model.reaches { it.sync is SyncState.Done }
            assertEquals(3, tries.get())
            model.dismiss()

            // Never free: the user cancels while it waits.
            auto.turn = CompletableDeferred()
            model.sync("mac")
            assertTrue(model.uiState.value.sync is SyncState.Running)
            model.cancel()
            model.reaches { it.sync == SyncState.Idle }
            assertEquals(3, tries.get())
            model.hide()
        }

    @Test
    fun `the rows are read with the devices here, when one comes or goes and after an automatic sync`() =
        runTest(main.dispatcher) {
            val auto = FakeAuto(on = true)
            val bridge = FakeSync { error("not reached") }
            val discovery = FakeDiscovery()
            val model = model(bridge, discovery, auto = auto)
            assertTrue(model.uiState.value.auto)
            model.showAndSettle()
            assertEquals(emptyList<String>(), bridge.asked.last())
            eventually { auto.reachable.lastOrNull() == true }
            model.findMac(discovery)
            eventually { bridge.asked.last() == listOf("mac") }

            val reads = bridge.asked.size
            auto.endings.emit(Unit)
            eventually { bridge.asked.size > reads }
            assertEquals(listOf("mac"), bridge.asked.last())

            model.hide()
            eventually { auto.reachable.last() == false }
        }

    @Test
    fun `a sync says what changed on both sides, and doesn't know when the other didn't say`() {
        val zero = Counts(0u, 0u, 0u)
        // Here: a login and a server; there: nothing to change.
        assertEquals(false, Took.here(report).nothing)
        assertEquals(true, Took.there(report)!!.nothing)
        // There: a folder changed counts too, with the vault's other items.
        val folder = report.copy(there = report.there!!.copy(folders = Counts(0u, 1u, 0u)))
        val there = Took.there(folder)!!
        assertEquals(false, there.nothing)
        assertEquals(Counts(0u, 1u, 0u), there.others)
        // An older version doesn't say: not known, never "nothing to change".
        assertEquals(null, Took.there(report.copy(there = null)))
        assertEquals(true, Took.here(report.copy(hosts = zero, logins = zero)).nothing)
        // Whatever numbers the other device says, nothing wraps round to none.
        val huge = report.there!!.copy(hosts = Counts(UInt.MAX_VALUE, 1u, 0u), shared = Counts(UInt.MAX_VALUE, 0u, 0u), folders = Counts(5u, 0u, 0u))
        val big = Took.there(report.copy(there = huge))!!
        assertEquals(false, big.nothing)
        assertEquals(UInt.MAX_VALUE, big.others.added)
        assertEquals(Int.MAX_VALUE, UInt.MAX_VALUE.toCount())
        assertEquals(7, 7u.toCount())
    }
}
