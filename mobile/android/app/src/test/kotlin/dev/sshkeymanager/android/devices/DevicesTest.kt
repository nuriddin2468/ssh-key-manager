package dev.sshkeymanager.android.devices

import dev.sshkeymanager.android.MainDispatcherRule
import dev.sshkeymanager.android.R
import dev.sshkeymanager.android.core.Authorization
import dev.sshkeymanager.android.core.CoreException
import dev.sshkeymanager.android.core.Counts
import dev.sshkeymanager.android.core.DeviceKnown
import dev.sshkeymanager.android.core.Elsewhere
import dev.sshkeymanager.android.core.ErrorCode
import dev.sshkeymanager.android.core.Failure
import dev.sshkeymanager.android.core.FoundDevice
import dev.sshkeymanager.android.core.FoundService
import dev.sshkeymanager.android.core.GitSite
import dev.sshkeymanager.android.core.LocalNetwork
import dev.sshkeymanager.android.core.LossAhead
import dev.sshkeymanager.android.core.LossAnswer
import dev.sshkeymanager.android.core.LossQuestion
import dev.sshkeymanager.android.core.LostDevice
import dev.sshkeymanager.android.core.MyDevice
import dev.sshkeymanager.android.core.OnlyHere
import dev.sshkeymanager.android.core.OnlyHereKind
import dev.sshkeymanager.android.core.RemovedDevice
import dev.sshkeymanager.android.core.RiskyHost
import dev.sshkeymanager.android.core.StartOverAhead
import dev.sshkeymanager.android.core.SyncChoices
import dev.sshkeymanager.android.core.SyncEnd
import dev.sshkeymanager.android.core.SyncReport
import dev.sshkeymanager.android.core.SyncReview
import dev.sshkeymanager.android.core.SyncUi
import dev.sshkeymanager.android.core.ThereReport
import dev.sshkeymanager.android.device.Networks
import dev.sshkeymanager.android.ui.Notice
import dev.sshkeymanager.android.ui.toCount
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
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
        val announced = mutableListOf<Pair<List<String>, Int>>()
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
        override fun announce(names: List<String>, port: Int, onResult: (Boolean) -> Unit) {
            announces++
            announced += names to port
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

        /** The names the phone goes by: one for each key its devices are on. */
        @Volatile var names = listOf("0011223344556677")

        override fun presenceNames() = names

        @Volatile var questions = emptyList<LossQuestion>()

        /** What was answered: the lost device's key and the one that says so, the answer, the yes. */
        val answered = CopyOnWriteArrayList<Triple<Pair<String, String>, LossAnswer, Authorization?>>()

        /** Why the core refuses an answer, if it does. */
        @Volatile var refuses: ErrorCode? = null

        /** The key handed over with the last answer, as the caller passed it. */
        @Volatile var handed: ByteArray? = null
        val mine = CopyOnWriteArrayList<String>()

        override fun lossQuestions() = questions

        override fun answerLoss(device: String, by: String, answer: LossAnswer, yes: Authorization?) {
            handed = (yes as? Authorization.DeviceKey)?.key
            // The core copies the key it's handed (as UniFFI does).
            answered += Triple(device to by, answer, if (yes is Authorization.DeviceKey) yes.copy(key = yes.key.copyOf()) else yes)
            refuses?.let { throw CoreException.Failed(it, "no") }
            questions = questions.filterNot { it.device.key == device && it.by.key == by }
            if (answer == LossAnswer.BY) lose(by)
        }

        override fun areMine(devices: List<String>) {
            mine += devices
            this.devices = this.devices.map { if (it.key in devices) it.copy(throughLost = false) else it }
        }

        /** Of a device's marking: those that syncs brought. */
        @Volatile var brought = emptyList<DeviceKnown>()

        /** What was marked lost: the device, those along with it, the yes. */
        val marked = CopyOnWriteArrayList<Triple<String, List<String>, Authorization>>()

        /** Marked lost, whether the user is done with it or not. */
        private val lost = CopyOnWriteArrayList<LostDevice>()
        val left = CopyOnWriteArrayList<LostDevice>()

        fun lose(key: String) {
            val device = devices.first { it.key == key }
            devices = devices - device
            lost += lostDevice(key, device.name)
            left += lost.last()
        }

        override fun lossAhead(device: String): LossAhead {
            val row = devices.firstOrNull { it.key == device } ?: throw CoreException.Failed(ErrorCode.NOT_FOUND, "no")
            return LossAhead(known(row.key, row.name), brought)
        }

        override fun markLost(device: String, also: List<String>, yes: Authorization) {
            handed = (yes as? Authorization.DeviceKey)?.key
            marked += Triple(device, also, if (yes is Authorization.DeviceKey) yes.copy(key = yes.key.copyOf()) else yes)
            refuses?.let { throw CoreException.Failed(it, "no") }
            (also + device).forEach(::lose)
        }

        override fun lostDevices() = left.toList()

        override fun lostDevice(device: String) = lost.firstOrNull { it.key == device }

        override fun lostHandled(device: String, lost: String) {
            left.removeIf { it.key == device && it.lost == lost }
        }

        override fun removedDevices() = listOf(RemovedDevice("old", "Old iMac", false))

        override fun gitSites() = listOf(GitSite("GitHub", "https://github.com/settings/keys"))

        /** What only the phone has; null when it can't be told. */
        @Volatile var ahead: StartOverAhead? =
            StartOverAhead(listOf(OnlyHere(OnlyHereKind.LOGIN, "Bank", false)), listOf(Elsewhere("mac", "2026-12-20T18:04:00Z")))

        /** The yeses the user started over with. */
        val startedOver = CopyOnWriteArrayList<Authorization>()

        override fun startOverAhead() = ahead ?: throw CoreException.Failed(ErrorCode.VAULT_LOCKED, "no")

        override fun startOver(yes: Authorization) {
            handed = (yes as? Authorization.DeviceKey)?.key
            startedOver += if (yes is Authorization.DeviceKey) yes.copy(key = yes.key.copyOf()) else yes
            refuses?.let { throw CoreException.Failed(it, "no") }
        }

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
    ) = main.ending(
        DevicesViewModel(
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
        ),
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

        val changes = AtomicInteger()

        override fun changed() {
            changes.incrementAndGet()
        }

        val answered = CopyOnWriteArrayList<Set<String>>()

        override fun answered(devices: Set<String>) {
            answered += devices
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
            assertEquals(listOf(listOf("0011223344556677") to 4000), discovery.announced)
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
    fun `after a loss it is announced under a name for each key its devices are on`() =
        runTest(main.dispatcher) {
            val discovery = FakeDiscovery()
            val bridge = FakeSync { error("not reached") }
            val model = model(bridge, discovery, presenceCheckMs = 20)
            model.show()
            model.reaches { it.reachable }
            // Marked lost: one device still has only the old key.
            bridge.names = listOf("new", "old")
            eventually { discovery.announced.lastOrNull()?.first == listOf("new", "old") }
            model.reaches { it.reachable }
            model.hide()
            assertTrue(discovery.announced.isEmpty())
        }

    @Test
    fun `names count as announced once all are settled and one is registered`() {
        val said = mutableListOf<Boolean>()
        val all = Announced(2, said::add)
        all.one(true)
        assertEquals(emptyList<Boolean>(), said)
        all.one(true)
        assertEquals(listOf(true), said)

        val some = Announced(3, said::add)
        some.one(false)
        some.one(true)
        assertEquals(1, said.size)
        some.one(false)
        assertEquals(listOf(true, true), said)

        val none = Announced(2, said::add)
        none.one(false)
        none.one(false)
        assertEquals(listOf(true, true, false), said)
    }

    private fun known(key: String, name: String) = DeviceKnown(key, name, null, false, "2026-12-01T10:00:00Z", null, false)

    private fun lostDevice(key: String, name: String) =
        LostDevice(key, name, false, "2026-12-22T10:00:00Z", emptyList(), told = true, more = false, unheard = emptyList(), recoveryRenewed = false)

    private val question = LossQuestion(device = known("laptop", "Laptop"), by = known("mac", "MacBook Pro"))

    @Test
    fun `a sync that ends on a question about a lost device opens it instead of failing`() =
        runTest(main.dispatcher) {
            val other = LossQuestion(device = known("laptop", "Laptop"), by = known("pc", "Office PC"))
            val discovery = FakeDiscovery()
            val bridge = FakeSync { SyncEnd.Failed("MacBook Pro", Failure.LOSS_ASKED) }
            val model = model(bridge, discovery)
            model.showAndSettle()
            model.findMac(discovery)
            bridge.questions = listOf(other, question)
            model.sync("mac")
            // By the device's key, whatever it is called: the one that says so, or the one it says is lost.
            val state = model.reaches { it.loss != null }
            assertEquals(LossState(question), state.loss)
            assertEquals(SyncState.Idle, state.sync)
            assertEquals(listOf(other, question), state.questions)

            // With the device said to be lost, the sync ends the same way.
            val about = LossQuestion(device = known("mac", "MacBook Pro"), by = known("pc", "Office PC"))
            bridge.questions = listOf(other, about)
            model.closeLoss()
            model.sync("mac")
            assertEquals(LossState(about), model.reaches { it.loss != null }.loss)
            bridge.questions = listOf(other, question)
            model.closeLoss()
            model.sync("mac")
            model.reaches { it.loss != null }

            // For later: it stays asked.
            model.closeLoss()
            assertEquals(null, model.uiState.value.loss)
            assertEquals(listOf(other, question), model.uiState.value.questions)
            model.hide()
        }

    @Test
    fun `an answer that marks a device lost goes to the core with the user's yes, and a wrong one is asked again`() =
        runTest(main.dispatcher) {
            val bridge = FakeSync { error("not reached") }
            bridge.questions = listOf(question)
            val auto = FakeAuto()
            val model = model(bridge, FakeDiscovery(), auto = auto)
            model.showAndSettle()
            model.openLoss(question)
            bridge.refuses = ErrorCode.WRONG_PASSPHRASE
            model.markLostWithPassword(LossAnswer.BY, "not it")
            val wrong = model.reaches { it.loss?.error != null }
            assertEquals(LossState(question, error = R.string.error_wrong_master), wrong.loss)
            assertEquals(0, auto.changes.get())

            bridge.refuses = null
            val key = ByteArray(32) { 7 }
            model.markLostWithKey(LossAnswer.BY, "slot", key)
            // The one that said so falsely is marked nowhere else: what is left to do opens here.
            val state = model.reaches { it.loss == null && it.lost != null }
            assertEquals(emptyList<LossQuestion>(), state.questions)
            assertEquals("MacBook Pro", state.lost?.device?.name)
            assertEquals(2, bridge.answered.size)
            assertEquals(Triple("laptop" to "mac", LossAnswer.BY, Authorization.MasterPassword("not it")), bridge.answered[0])
            val (about, answer, yes) = bridge.answered[1]
            assertEquals("laptop" to "mac", about)
            assertEquals(LossAnswer.BY, answer)
            assertTrue((yes as Authorization.DeviceKey).key.all { it == 7.toByte() })
            // The copy handed over is wiped; the caller's own is the caller's to wipe.
            assertTrue(bridge.handed!!.all { it == 0.toByte() })
            assertTrue(key.all { it == 7.toByte() })
            // The other devices are to hear of it.
            assertEquals(1, auto.changes.get())

            // The one it named was marked there first, with what is left to do.
            bridge.questions = listOf(question)
            model.closeLost()
            model.openLoss(question)
            model.markLostWithPassword(LossAnswer.DEVICE, "master")
            assertEquals(null, model.reaches { it.loss == null && it.questions.isEmpty() }.lost)
            assertEquals(Notice.Text(R.string.loss_marked, "Laptop"), model.notice.first())
            model.hide()
        }

    @Test
    fun `a device is marked lost with those that aren't the user's, and what is left to do stays until done`() =
        runTest(main.dispatcher) {
            val bridge = FakeSync { error("not reached") }
            val others = listOf("pc" to "Office PC", "box" to "Box")
            bridge.devices = bridge.devices + others.map { (key, name) -> mac.copy(key = key, name = name) }
            bridge.brought = others.map { (key, name) -> known(key, name).copy(from = "MacBook Pro") }
            bridge.questions = listOf(question)
            val auto = FakeAuto()
            val model = model(bridge, FakeDiscovery(), auto = auto)
            model.showAndSettle()
            assertEquals(listOf("old"), model.uiState.value.removed.map { it.key })
            model.openMark("mac")
            val mark = model.reaches { it.mark != null }.mark!!
            assertEquals("MacBook Pro" to bridge.brought, mark.ahead.device.name to mark.ahead.brought)

            // Not without the right yes, and nothing is marked or noted.
            bridge.refuses = ErrorCode.WRONG_PASSPHRASE
            model.markWithPassword(setOf("box"), "not it")
            assertEquals(MarkState(mark.ahead, error = R.string.error_wrong_master), model.reaches { it.mark?.error != null }.mark)
            assertEquals(0, auto.changes.get() + bridge.mine.size)

            bridge.refuses = null
            val key = ByteArray(32) { 7 }
            model.markWithKey(setOf("box"), "slot", key)
            val state = model.reaches { it.mark == null && it.lost != null }
            assertEquals("mac", state.lost?.device?.key)
            assertEquals(listOf("GitHub"), state.lost?.gitSites?.map { it.name })
            assertEquals(listOf("me", "pc"), state.devices.map { it.key })
            assertEquals("mac" to listOf("box"), bridge.marked.last().let { it.first to it.second })
            assertTrue((bridge.marked.last().third as Authorization.DeviceKey).key.all { it == 7.toByte() })
            // The copy handed over is wiped; the caller's own is the caller's to wipe.
            assertTrue(bridge.handed!!.all { it == 0.toByte() })
            assertTrue(key.all { it == 7.toByte() })
            // The one left ticked is the user's: not listed again.
            assertEquals(listOf("pc"), bridge.mine.toList())
            assertEquals(1, auto.changes.get())
            // The open question about one of them is answered with it.
            assertEquals(listOf(setOf("laptop", "mac")), auto.answered.toList())

            // For later: both stay on My devices.
            model.closeLost()
            assertEquals(setOf("mac", "box"), model.uiState.value.left.map { it.key }.toSet())
            model.openLeft(model.uiState.value.left.first { it.key == "box" })
            val box = model.reaches { it.lost != null }.lost!!.device
            assertEquals("Box", box.name)
            model.lostDone(box)
            assertEquals(listOf("mac"), model.reaches { it.lost == null }.left.map { it.key })
            model.hide()
        }

    @Test
    fun `a device to mark that went meanwhile is asked about anew, or no more`() =
        runTest(main.dispatcher) {
            val bridge = FakeSync { error("not reached") }
            bridge.brought = listOf(known("pc", "Office PC").copy(from = "MacBook Pro"))
            val model = model(bridge, FakeDiscovery())
            model.showAndSettle()
            model.openMark("mac")
            model.reaches { it.mark != null }
            // The one along with it isn't the user's any more.
            bridge.brought = emptyList()
            bridge.refuses = ErrorCode.NOT_FOUND
            model.markWithPassword(setOf("pc"), "master")
            val again = model.reaches { it.mark?.error != null }.mark!!
            assertEquals(R.string.error_conflict to emptyList<DeviceKnown>(), again.error to again.ahead.brought)
            // Nor is the device itself.
            bridge.devices = bridge.devices.filterNot { it.key == "mac" }
            model.markWithPassword(emptySet(), "master")
            model.reaches { it.mark == null }
            assertEquals(Notice.Text(R.string.error_conflict), model.notice.first())
            // Nothing open: nothing is sent.
            val sent = bridge.marked.size
            model.markWithKey(emptySet(), "slot", ByteArray(32) { 7 })
            assertEquals(sent, bridge.marked.size)
            model.hide()
        }

    @Test
    fun `starting over shows what goes first, and takes the user's yes once`() =
        runTest(main.dispatcher) {
            val bridge = FakeSync { error("not reached") }
            val model = model(bridge, FakeDiscovery())
            model.showAndSettle()
            // Nothing open: nothing is sent.
            model.startOverWithPassword("master")
            assertEquals(0, bridge.startedOver.size)
            model.openStartOver()
            val start = model.reaches { it.startOver != null }.startOver!!
            assertEquals(StartOverState(bridge.ahead!!), start)
            model.closeStartOver()
            assertEquals(null, model.uiState.value.startOver)

            // A wrong yes leaves the phone as it was, and says so.
            model.openStartOver()
            model.reaches { it.startOver != null }
            bridge.refuses = ErrorCode.WRONG_PASSPHRASE
            model.startOverWithPassword("not it")
            assertEquals(start.copy(error = R.string.error_wrong_master), model.reaches { it.startOver?.error != null }.startOver)

            bridge.refuses = null
            val key = ByteArray(32) { 7 }
            model.startOverWithKey("slot", key)
            // It waits for the app to start again: no second yes, no way back.
            model.startOverWithPassword("master")
            model.closeStartOver()
            eventually { bridge.startedOver.size == 2 && bridge.handed?.all { it == 0.toByte() } == true }
            assertEquals(start.copy(sending = true), model.uiState.value.startOver)
            assertTrue((bridge.startedOver.last() as Authorization.DeviceKey).key.all { it == 7.toByte() })
            assertTrue(key.all { it == 7.toByte() })
            model.hide()
        }

    @Test
    fun `starting over isn't offered blind`() =
        runTest(main.dispatcher) {
            val bridge = FakeSync { error("not reached") }
            bridge.ahead = null
            val model = model(bridge, FakeDiscovery())
            model.showAndSettle()
            model.openStartOver()
            assertEquals(Notice.Text(R.string.error_other), model.notice.first())
            assertEquals(null, model.uiState.value.startOver)
            model.hide()
        }

    @Test
    fun `keeping both needs no yes, and a question that went meanwhile closes and says so`() =
        runTest(main.dispatcher) {
            val bridge = FakeSync { error("not reached") }
            bridge.questions = listOf(question)
            val auto = FakeAuto()
            val model = model(bridge, FakeDiscovery(), auto = auto)
            model.showAndSettle()
            model.openLoss(question)
            model.keepBoth()
            model.reaches { it.loss == null && it.questions.isEmpty() }
            assertEquals(listOf(Triple("laptop" to "mac", LossAnswer.NEITHER, null)), bridge.answered.toList())
            assertEquals(1, auto.changes.get())
            assertEquals(listOf(setOf("laptop", "mac")), auto.answered.toList())

            model.openLoss(question)
            bridge.refuses = ErrorCode.NOT_FOUND
            model.keepBoth()
            model.reaches { it.loss == null }
            assertEquals(Notice.Text(R.string.loss_gone), model.notice.first())
            assertEquals(1, auto.changes.get())
            // Nothing open: nothing is sent.
            model.keepBoth()
            assertEquals(2, bridge.answered.size)
            model.hide()
        }

    @Test
    fun `a device that came through a lost one can be told to be the user's`() =
        runTest(main.dispatcher) {
            val bridge = FakeSync { error("not reached") }
            bridge.devices = listOf(me, mac.copy(throughLost = true))
            val model = model(bridge, FakeDiscovery())
            model.showAndSettle()
            model.isMine("mac")
            model.reaches { state -> state.devices.none { it.throughLost } }
            assertEquals(listOf("mac"), bridge.mine.toList())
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

                    override fun presenceNames(): List<String> = throw unreadable

                    override fun lossQuestions(): List<LossQuestion> = throw unreadable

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
