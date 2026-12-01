package dev.sshkeymanager.android.devices

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import dev.sshkeymanager.android.core.CoreException
import dev.sshkeymanager.android.core.Failure
import dev.sshkeymanager.android.core.FoundDevice
import dev.sshkeymanager.android.core.FoundService
import dev.sshkeymanager.android.core.LocalNetwork
import dev.sshkeymanager.android.core.MyDevice
import dev.sshkeymanager.android.core.PhoneDevice
import dev.sshkeymanager.android.core.RiskyEnvironment
import dev.sshkeymanager.android.core.RiskyHost
import dev.sshkeymanager.android.core.SyncChoices
import dev.sshkeymanager.android.core.SyncEnd
import dev.sshkeymanager.android.core.SyncReport
import dev.sshkeymanager.android.core.SyncReview
import dev.sshkeymanager.android.core.SyncUi
import dev.sshkeymanager.android.device.Networks
import java.util.concurrent.LinkedBlockingQueue
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** What syncing asks of the core (`PhoneDevice`); tests stand in for it. */
interface SyncBridge {
    fun myDevices(): List<MyDevice>

    fun presenceName(): String?

    fun recognize(services: List<FoundService>, networks: List<LocalNetwork>): List<FoundDevice>

    /** Blocks until the sync ends. */
    fun sync(device: FoundDevice, ui: SyncUi): SyncEnd

    /** Returns the port. */
    fun listen(networks: List<LocalNetwork>, ui: SyncUi): Int

    fun stopListening()

    fun cancel()

    fun syncValue(item: String, field: String, theirs: Boolean): String
}

class RustSync(private val device: () -> PhoneDevice) : SyncBridge {
    override fun myDevices() = device().myDevices()

    override fun presenceName() = device().presenceName()

    override fun recognize(services: List<FoundService>, networks: List<LocalNetwork>) = device().recognize(services, networks)

    override fun sync(device: FoundDevice, ui: SyncUi) = device().sync(device, ui)

    override fun listen(networks: List<LocalNetwork>, ui: SyncUi) = device().listen(networks, ui).toInt()

    override fun stopListening() = device().stopListening()

    override fun cancel() = device().cancel()

    override fun syncValue(item: String, field: String, theirs: Boolean) = device().syncValue(item, field, theirs)
}

/** Where a sync stands, as the Devices screen shows it. */
sealed interface SyncState {
    data object Idle : SyncState

    data class Running(val peer: String?, val incoming: Boolean) : SyncState

    /** This user decides before the sync goes on. */
    data class Review(val peer: String, val review: SyncReview) : SyncState

    data class AskHosts(val peer: String, val hosts: List<RiskyHost>) : SyncState

    data class AskVariables(val peer: String, val environments: List<RiskyEnvironment>) : SyncState

    data class Done(val peer: String?, val report: SyncReport) : SyncState

    data class Failed(val peer: String?, val reason: Failure) : SyncState
}

data class DevicesState(
    val devices: List<MyDevice> = emptyList(),
    /** The user's devices found on the network, by key. */
    val found: Map<String, FoundDevice> = emptyMap(),
    /** This phone listens and is announced. */
    val reachable: Boolean = false,
    /** Android refused the local network. */
    val denied: Boolean = false,
    val sync: SyncState = SyncState.Idle,
)

/**
 * The user's devices, and syncing with them. While the screen is on (from
 * [show] to [hide]) the phone looks for them and is reachable: it listens
 * and is announced under its presence name, renewed as the name changes
 * every ten minutes. A sync runs in the core on [io]; the core asks the
 * user through [Conversation]. `onUse` counts a sync as use of the app, so
 * the vault doesn't lock under it.
 */
class DevicesViewModel(
    private val bridge: SyncBridge,
    private val discovery: Discovery,
    private val networks: Networks,
    private val onUse: () -> Unit,
    private val onChanged: suspend () -> Unit,
    private val io: CoroutineDispatcher = Dispatchers.IO,
) : ViewModel() {
    private val state = MutableStateFlow(DevicesState())
    val uiState: StateFlow<DevicesState> = state.asStateFlow()

    private val talk = Conversation()
    private var presence: Job? = null

    /** The screen is on: load the list, look for the user's devices and be found. */
    fun show() {
        viewModelScope.launch { reload() }
        discovery.start(
            onChange = { services ->
                val found = bridge.recognize(services, networks.current())
                state.update { it.copy(found = found.associateBy { device -> device.key }) }
            },
            onDenied = { state.update { it.copy(denied = true) } },
        )
        presence?.cancel()
        // Off the main thread throughout: the core and NsdManager are called
        // from here, and the wait is in real time.
        presence =
            viewModelScope.launch(io) {
                var announced: String? = null
                var port: Int? = null
                while (isActive) {
                    val name = runCatching { bridge.presenceName() }.getOrNull()
                    if (name != null && port == null) {
                        port = runCatching { bridge.listen(networks.current(), talk) }.getOrNull()
                    }
                    if (name != announced && port != null) {
                        if (name != null) discovery.announce(name, port) else discovery.withdraw()
                        announced = name
                    }
                    state.update { it.copy(reachable = announced != null) }
                    delay(PRESENCE_CHECK_MS)
                }
            }
    }

    /** The screen is off: stop looking and being found. A sync going on goes on. */
    fun hide() {
        presence?.cancel()
        presence = null
        discovery.stop()
        discovery.withdraw()
        bridge.stopListening()
        state.update { it.copy(reachable = false, found = emptyMap()) }
    }

    private suspend fun reload() {
        val devices = withContext(io) { runCatching { bridge.myDevices() }.getOrDefault(emptyList()) }
        state.update { it.copy(devices = devices) }
    }

    /** Syncs with the device of `key`, found on the network. */
    fun sync(key: String) {
        val device = state.value.found[key] ?: return
        if (state.value.sync.busy) return
        state.update { it.copy(sync = SyncState.Running(null, incoming = false)) }
        viewModelScope.launch {
            val end = withContext(io) { bridge.sync(device, talk) }
            finished(end)
        }
    }

    private suspend fun finished(end: SyncEnd) {
        // The list and the vault's screens first, then how it ended.
        onUse()
        reload()
        onChanged()
        state.update {
            it.copy(
                sync =
                    when (end) {
                        is SyncEnd.Synced -> SyncState.Done(end.peer, end.report)
                        is SyncEnd.Failed ->
                            if (end.reason == Failure.CANCELLED) SyncState.Idle else SyncState.Failed(end.peer, end.reason)
                    },
            )
        }
    }

    /** This user's choices on the review; null cancels the sync. */
    fun decide(choices: SyncChoices?) {
        state.update { it.copy(sync = SyncState.Running((it.sync as? SyncState.Review)?.peer, incoming = false)) }
        talk.decided(choices)
    }

    fun allowHosts(allow: Boolean) {
        talk.allowed(allow)
    }

    fun allowVariables(allow: Boolean) {
        talk.allowed(allow)
    }

    /** One value of a conflict under review, when the user asks to see it. */
    suspend fun value(item: String, field: String, theirs: Boolean): String? =
        withContext(io) {
            try {
                bridge.syncValue(item, field, theirs)
            } catch (_: CoreException) {
                null
            }
        }

    fun cancel() {
        talk.cancel()
        bridge.cancel()
    }

    fun dismiss() {
        state.update { if (it.sync.busy) it else it.copy(sync = SyncState.Idle) }
    }

    override fun onCleared() {
        hide()
        if (state.value.sync.busy) cancel()
    }

    /**
     * The core's questions during a sync, answered by the user on the main
     * thread: the core's thread waits here, never the main thread.
     */
    private inner class Conversation : SyncUi {
        private val choices = LinkedBlockingQueue<Choice>()
        private val allows = LinkedBlockingQueue<Boolean>()

        override fun started(peer: String?, incoming: Boolean) {
            onUse()
            state.update { it.copy(sync = SyncState.Running(peer, incoming)) }
        }

        override fun decide(peer: String, review: SyncReview): SyncChoices? {
            choices.clear()
            onUse()
            state.update { it.copy(sync = SyncState.Review(peer, review)) }
            return choices.take().choices
        }

        override fun allowRiskyHosts(peer: String, hosts: List<RiskyHost>): Boolean {
            allows.clear()
            state.update { it.copy(sync = SyncState.AskHosts(peer, hosts)) }
            return allows.take().also { state.update { s -> s.copy(sync = SyncState.Running(peer, false)) } }
        }

        override fun allowRiskyVariables(peer: String, environments: List<RiskyEnvironment>): Boolean {
            allows.clear()
            state.update { it.copy(sync = SyncState.AskVariables(peer, environments)) }
            return allows.take().also { state.update { s -> s.copy(sync = SyncState.Running(peer, false)) } }
        }

        override fun ended(end: SyncEnd) {
            viewModelScope.launch { finished(end) }
        }

        fun decided(choices: SyncChoices?) {
            this.choices.offer(Choice(choices))
        }

        fun allowed(allow: Boolean) {
            allows.offer(allow)
        }

        fun cancel() {
            choices.offer(Choice(null))
            allows.offer(false)
        }
    }

    private class Choice(val choices: SyncChoices?)

    companion object {
        /** How often the presence name is looked at: it changes every ten minutes. */
        const val PRESENCE_CHECK_MS = 30_000L
    }
}

/** A sync is going on, or waits for the user. */
val SyncState.busy: Boolean
    get() =
        this is SyncState.Running || this is SyncState.Review || this is SyncState.AskHosts || this is SyncState.AskVariables
