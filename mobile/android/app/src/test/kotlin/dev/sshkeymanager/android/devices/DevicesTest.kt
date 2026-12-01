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
import dev.sshkeymanager.android.device.Networks
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class DevicesTest {
    @get:Rule val main = MainDispatcherRule()

    private object Home : Networks {
        override fun current() = listOf(LocalNetwork("192.168.1.40", 24u))

        override fun onLocalNetwork() = true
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

    private class FakeDiscovery : Discovery {
        var onChange: ((List<FoundService>) -> Unit)? = null
        val announced = mutableListOf<Pair<String, Int>>()
        var withdrawn = 0
        var stopped = 0

        override fun start(onChange: (List<FoundService>) -> Unit, onDenied: () -> Unit) {
            this.onChange = onChange
        }

        override fun stop() {
            stopped++
        }

        override fun announce(name: String, port: Int) {
            announced += name to port
        }

        override fun withdraw() {
            withdrawn++
        }
    }

    private inner class FakeSync(private val script: (SyncUi) -> SyncEnd) : SyncBridge {
        var listening = false
        var cancelled = 0

        override fun myDevices() = listOf(me, mac)

        override fun presenceName() = "0011223344556677"

        override fun recognize(services: List<FoundService>, networks: List<LocalNetwork>) =
            services.filter { it.name == "mac-presence" }.map { FoundDevice("mac", listOf("192.168.1.24:${it.port}")) }

        override fun sync(device: FoundDevice, ui: SyncUi) = script(ui)

        override fun listen(networks: List<LocalNetwork>, ui: SyncUi): Int {
            listening = true
            return 4000
        }

        override fun stopListening() {
            listening = false
        }

        override fun cancel() {
            cancelled++
        }

        override fun syncValue(item: String, field: String, theirs: Boolean) = if (theirs) "there" else "here"
    }

    private fun model(bridge: SyncBridge, discovery: Discovery, uses: MutableList<Unit> = mutableListOf()) =
        DevicesViewModel(bridge, discovery, Home, onUse = { uses += Unit }, onChanged = {}, io = Dispatchers.IO)

    /** Waits in real time: the core's thread is a real one, which the test's virtual clock doesn't wait for. */
    /** On screen, once it is reachable and has its list: the work [DevicesViewModel.show] starts is done. */
    private suspend fun DevicesViewModel.showAndSettle() {
        show()
        reaches { it.reachable && it.devices.isNotEmpty() }
    }

    private suspend fun DevicesViewModel.reaches(predicate: (DevicesState) -> Boolean): DevicesState =
        withContext(Dispatchers.Default) { withTimeout(5_000) { uiState.first(predicate) } }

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
                    SyncEnd.Synced("MacBook Pro", report)
                }
            val discovery = FakeDiscovery()
            val uses = mutableListOf<Unit>()
            val model = model(bridge, discovery, uses)
            model.showAndSettle()
            discovery.onChange!!(listOf(FoundService("mac-presence", listOf("192.168.1.24"), 5000u, "2")))
            model.reaches { it.found.isNotEmpty() }
            model.sync("mac")
            val asked = model.reaches { it.sync is SyncState.Review }.sync as SyncState.Review
            assertEquals(review, asked.review)
            model.decide(SyncChoices(emptyList(), emptyList(), listOf("jump"), emptyList(), false, emptyList(), emptyList(), emptyList(), emptyList()))
            model.reaches { it.sync is SyncState.AskHosts }
            model.allowHosts(true)
            val done = model.reaches { it.sync is SyncState.Done }.sync as SyncState.Done
            assertEquals(report, done.report)
            assertEquals(listOf("jump"), decided?.apply)
            assertEquals(true, allowed)
            // A sync counts as use: the vault doesn't lock under it.
            assertTrue(uses.isNotEmpty())
            model.dismiss()
            assertEquals(SyncState.Idle, model.uiState.value.sync)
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
                        SyncEnd.Synced("MacBook Pro", report)
                    }
                }
            val discovery = FakeDiscovery()
            val model = model(bridge, discovery)
            model.showAndSettle()
            discovery.onChange!!(listOf(FoundService("mac-presence", listOf("192.168.1.24"), 5000u, "2")))
            model.reaches { it.found.isNotEmpty() }
            model.sync("mac")
            model.reaches { it.sync is SyncState.Review }
            model.decide(null)
            model.reaches { it.sync == SyncState.Idle }
            model.hide()
        }

    @Test
    fun `a device not found can't be synced with`() =
        runTest(main.dispatcher) {
            val model = model(FakeSync { error("not reached") }, FakeDiscovery())
            model.sync("mac")
            assertEquals(SyncState.Idle, model.uiState.value.sync)
        }
}
