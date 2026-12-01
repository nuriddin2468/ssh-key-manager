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
import java.util.concurrent.CompletableFuture
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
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
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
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

    /** One value of a conflict's field under review, by the field's id. */
    fun syncValue(item: String, field: String, theirs: Boolean): String

    /** Renames this phone, as the user's devices will see it. */
    fun rename(name: String): String
}

class RustSync(private val device: () -> PhoneDevice, private val names: DeviceNames) : SyncBridge {
    override fun myDevices() = device().myDevices()

    override fun presenceName() = device().presenceName()

    override fun recognize(services: List<FoundService>, networks: List<LocalNetwork>) = device().recognize(services, networks)

    override fun sync(device: FoundDevice, ui: SyncUi) = device().sync(device, ui)

    override fun listen(networks: List<LocalNetwork>, ui: SyncUi) = device().listen(networks, ui).toInt()

    override fun stopListening() = device().stopListening()

    override fun cancel() = device().cancel()

    override fun syncValue(item: String, field: String, theirs: Boolean) = device().syncValue(item, field, theirs)

    override fun rename(name: String): String {
        val device = device()
        device.setName(name)
        return device.name().also { names.deviceName = it }
    }
}

/** The name the user gave this phone, kept for the next start. */
interface DeviceNames {
    var deviceName: String?
}

/** Whether the phone may use the local network (`ACCESS_LOCAL_NETWORK` on Android 17; granted before). */
fun interface LocalNetworkAccess {
    fun granted(): Boolean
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
    /** The list was read: [added] says something. */
    val loaded: Boolean = false,
    /** The user's devices found on the network, by key. */
    val found: Map<String, FoundDevice> = emptyMap(),
    /** This phone listens and Android confirmed it is announced. */
    val reachable: Boolean = false,
    /** The phone may not use the local network yet: the screen asks. */
    val needsPermission: Boolean = false,
    /** Android refused the local network: the app's settings can allow it. */
    val denied: Boolean = false,
    /** The phone is on Wi-Fi (or Ethernet), where the user's computers are. */
    val onLocalNetwork: Boolean = true,
    /** Why this phone's device key couldn't be read, if it couldn't. */
    val keyProblem: String? = null,
    val sync: SyncState = SyncState.Idle,
) {
    /** This phone is one of the user's devices: else it is added again from a computer. */
    val added: Boolean get() = !loaded || devices.any { it.`this` }
}

/**
 * The user's devices, and syncing with them. While the screen is on (from
 * [show] to [hide]) and the phone may use the local network, it looks for
 * them and is reachable: it listens and is announced under its presence
 * name, renewed as the name changes every ten minutes. Leaving the screen
 * wins over whatever is still starting.
 *
 * A sync runs in the core on [io]; the core asks the user through
 * [Conversation], one question at a time, each answered once (by the user,
 * or with "no" when the sync ends). While a sync runs the vault doesn't
 * lock: `onUse` is called every [keepAwakeMs] until it ends.
 */
class DevicesViewModel(
    private val bridge: SyncBridge,
    private val discovery: Discovery,
    private val networks: Networks,
    private val access: LocalNetworkAccess,
    private val onUse: () -> Unit,
    private val onChanged: suspend () -> Unit,
    private val io: CoroutineDispatcher = Dispatchers.IO,
    private val keepAwakeMs: Long = KEEP_AWAKE_MS,
    private val presenceCheckMs: Long = PRESENCE_CHECK_MS,
) : ViewModel() {
    private val state = MutableStateFlow(DevicesState())
    val uiState: StateFlow<DevicesState> = state.asStateFlow()

    private val talk = Conversation()
    private var presence: Job? = null
    private var awake: Job? = null

    /** One presence step at a time: a late one of a screen left finds it left. */
    private val presenceLock = Mutex()

    /** The screen is on: load the list, then look for the user's devices and be found, if the phone may. */
    fun show() {
        viewModelScope.launch { reload() }
        state.update { it.copy(onLocalNetwork = networks.onLocalNetwork()) }
        if (!access.granted()) {
            state.update { it.copy(needsPermission = true, reachable = false) }
            return
        }
        state.update { it.copy(needsPermission = false, denied = false) }
        look()
    }

    /** The user answered Android's question about the local network. */
    fun permissionAnswered(granted: Boolean) {
        if (granted) {
            state.update { it.copy(needsPermission = false, denied = false) }
            hide()
            show()
        } else {
            state.update { it.copy(needsPermission = false, denied = true) }
        }
    }

    private fun look() {
        discovery.start(
            onChange = { services ->
                val found = bridge.recognize(services, networks.current())
                state.update { it.copy(found = found.associateBy { device -> device.key }) }
            },
            onDenied = { state.update { it.copy(denied = true, reachable = false) } },
        )
        presence?.cancel()
        // Off the main thread throughout: the core and NsdManager are called
        // from here, and the wait is in real time.
        presence =
            viewModelScope.launch(io) {
                var announced: String? = null
                var port: Int? = null
                // The name Android confirmed it announces; whether it refused the last one.
                val registered = AtomicReference<String?>(null)
                val refused = AtomicBoolean(false)
                try {
                    while (isActive) {
                        presenceLock.withLock {
                            if (!isActive) return@withLock
                            // Refused: announced again.
                            if (refused.getAndSet(false)) announced = null
                            val name = runCatching { bridge.presenceName() }.getOrNull()
                            if (name != null && port == null) {
                                port = runCatching { bridge.listen(networks.current(), talk) }.getOrNull()
                                // Left meanwhile: what this opened closes.
                                if (!isActive) {
                                    if (port != null) bridge.stopListening()
                                    return@withLock
                                }
                            }
                            val at = port
                            if (name != announced && at != null) {
                                if (name != null) {
                                    registered.set(null)
                                    discovery.announce(name, at) { ok ->
                                        if (ok) registered.set(name) else refused.set(true)
                                        if (isActive) state.update { it.copy(reachable = ok) }
                                    }
                                } else {
                                    discovery.withdraw()
                                    registered.set(null)
                                }
                                announced = name
                                if (!isActive) {
                                    discovery.withdraw()
                                    return@withLock
                                }
                            }
                            state.update {
                                it.copy(
                                    reachable = name != null && registered.get() == name,
                                    onLocalNetwork = networks.onLocalNetwork(),
                                )
                            }
                        }
                        delay(presenceCheckMs)
                    }
                } finally {
                    registered.set(null)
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
        val read = withContext(io) { runCatching { bridge.myDevices() } }
        state.update {
            read.fold(
                onSuccess = { devices -> it.copy(devices = devices, loaded = true, keyProblem = null) },
                onFailure = { error ->
                    when (error) {
                        is CoreException -> it.copy(devices = emptyList(), loaded = false)
                        else -> it.copy(devices = emptyList(), loaded = false, keyProblem = error.message ?: error.toString())
                    }
                },
            )
        }
    }

    /** Syncs with the device of `key`, found on the network. */
    fun sync(key: String) {
        val device = state.value.found[key] ?: return
        if (state.value.sync.busy) return
        state.update { it.copy(sync = SyncState.Running(null, incoming = false)) }
        talk.begin()
        viewModelScope.launch {
            val end =
                withContext(io) {
                    try {
                        bridge.sync(device, talk)
                    } catch (error: CoreException) {
                        SyncEnd.Failed(null, Failure.BROKEN)
                    } catch (error: Exception) {
                        // This phone's device key couldn't be read.
                        state.update { it.copy(keyProblem = error.message ?: error.toString()) }
                        SyncEnd.Failed(null, Failure.CANCELLED)
                    }
                }
            finished(end)
        }
    }

    private suspend fun finished(end: SyncEnd) {
        // Whatever still waits for this user's answer gets "no": the sync is over.
        talk.end()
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
        talk.answer(choices)
    }

    fun allowHosts(allow: Boolean) {
        talk.answer(allow)
    }

    fun allowVariables(allow: Boolean) {
        talk.answer(allow)
    }

    /** One value of a conflict under review (`field`, its id), when the user asks to see it; null if it can't be shown. */
    suspend fun value(item: String, field: String, theirs: Boolean): String? =
        withContext(io) {
            try {
                bridge.syncValue(item, field, theirs)
            } catch (_: CoreException) {
                null
            }
        }

    /** Renames this phone; the list shows the new name. */
    fun rename(name: String) {
        viewModelScope.launch {
            withContext(io) { runCatching { bridge.rename(name) } }
            reload()
        }
    }

    fun cancel() {
        talk.cancelQuestion()
        bridge.cancel()
    }

    fun dismiss() {
        state.update { if (it.sync.busy) it else it.copy(sync = SyncState.Idle) }
    }

    override fun onCleared() {
        hide()
        if (state.value.sync.busy) cancel()
        awake?.cancel()
    }

    /** Keeps the vault from locking while a sync runs: a sync counts as use. */
    private fun keepAwake() {
        awake?.cancel()
        awake =
            viewModelScope.launch(io) {
                while (isActive) {
                    onUse()
                    delay(keepAwakeMs)
                }
            }
    }

    /**
     * The core's questions during a sync, answered by the user on the main
     * thread: the core's thread waits here, never the main thread. Each
     * question has an answer of its own, given once: by the user, or with
     * "no" ([end]) when the sync is over or cancelled. A question of a sync
     * that is over is answered "no" at once.
     */
    private inner class Conversation : SyncUi {
        private val waiting = AtomicReference<CompletableFuture<Any?>?>(null)
        private val running = AtomicBoolean(false)

        /** A sync begins. */
        fun begin() {
            running.set(true)
            keepAwake()
        }

        /** The sync is over: what waits for an answer gets "no". */
        fun end() {
            running.set(false)
            awake?.cancel()
            awake = null
            waiting.getAndSet(null)?.complete(null)
        }

        /** Asks the user (`show`) and waits for the answer; null for "no". */
        private fun ask(show: () -> Unit): Any? {
            val answer = CompletableFuture<Any?>()
            waiting.getAndSet(answer)?.complete(null)
            if (!running.get()) {
                // The sync ended before its question came.
                waiting.compareAndSet(answer, null)
                return null
            }
            onUse()
            show()
            return answer.get()
        }

        fun answer(value: Any?) {
            waiting.getAndSet(null)?.complete(value)
        }

        fun cancelQuestion() {
            waiting.getAndSet(null)?.complete(null)
        }

        override fun started(peer: String?, incoming: Boolean) {
            if (incoming) begin()
            onUse()
            state.update { it.copy(sync = SyncState.Running(peer, incoming)) }
        }

        override fun decide(peer: String, review: SyncReview): SyncChoices? =
            ask { state.update { it.copy(sync = SyncState.Review(peer, review)) } } as? SyncChoices

        override fun allowRiskyHosts(peer: String, hosts: List<RiskyHost>): Boolean {
            val allowed = ask { state.update { it.copy(sync = SyncState.AskHosts(peer, hosts)) } } == true
            state.update { if (it.sync is SyncState.AskHosts) it.copy(sync = SyncState.Running(peer, false)) else it }
            return allowed
        }

        override fun allowRiskyVariables(peer: String, environments: List<RiskyEnvironment>): Boolean {
            val allowed = ask { state.update { it.copy(sync = SyncState.AskVariables(peer, environments)) } } == true
            state.update { if (it.sync is SyncState.AskVariables) it.copy(sync = SyncState.Running(peer, false)) else it }
            return allowed
        }

        override fun ended(end: SyncEnd) {
            // An incoming sync: no answer waits past it.
            end()
            viewModelScope.launch { finished(end) }
        }
    }

    companion object {
        /** How often the presence name is looked at: it changes every ten minutes. */
        const val PRESENCE_CHECK_MS = 30_000L

        /** How often a sync counts as use: well within the shortest time the vault locks after. */
        const val KEEP_AWAKE_MS = 15_000L
    }
}

/** A sync is going on, or waits for the user. */
val SyncState.busy: Boolean
    get() =
        this is SyncState.Running || this is SyncState.Review || this is SyncState.AskHosts || this is SyncState.AskVariables
