package dev.sshkeymanager.android.devices

import androidx.annotation.StringRes
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import dev.sshkeymanager.android.R
import dev.sshkeymanager.android.core.Authorization
import dev.sshkeymanager.android.core.CoreException
import dev.sshkeymanager.android.core.DeviceKnown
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
import dev.sshkeymanager.android.core.PhoneDevice
import dev.sshkeymanager.android.core.RemovedDevice
import dev.sshkeymanager.android.core.Retirement
import dev.sshkeymanager.android.core.RiskyEnvironment
import dev.sshkeymanager.android.core.RiskyHost
import dev.sshkeymanager.android.core.StartOverAhead
import dev.sshkeymanager.android.core.SyncChoices
import dev.sshkeymanager.android.core.SyncEnd
import dev.sshkeymanager.android.core.SyncReport
import dev.sshkeymanager.android.core.SyncReview
import dev.sshkeymanager.android.core.SyncUi
import dev.sshkeymanager.android.device.DeviceIdentity
import dev.sshkeymanager.android.device.Networks
import dev.sshkeymanager.android.device.StartOver
import dev.sshkeymanager.android.terminal.PhoneKeyState
import dev.sshkeymanager.android.terminal.PhoneKeys
import dev.sshkeymanager.android.ui.Notice
import dev.sshkeymanager.android.ui.coreCode
import dev.sshkeymanager.android.ui.messageFor
import java.io.File
import java.util.concurrent.CompletableFuture
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/** What syncing asks of the core (`PhoneDevice`); tests stand in for it. */
interface SyncBridge {
    /** The user's devices; `here`, the keys of those found on the network now, for what their rows say. */
    fun myDevices(here: List<String>): List<MyDevice>

    /** The names this phone is announced under: one for each key its devices may still be on. */
    fun presenceNames(): List<String>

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

    /** Retires the records of device keys this phone had before, once it is one of the user's devices again. */
    fun retireOld()

    /**
     * Puts this phone's SSH key in its device record, making the key first
     * if the phone can, so the user's computers offer to put it on their
     * servers. Nothing changes until the phone is one of the user's devices.
     */
    fun publishKey()

    /** What the user's other devices say of a lost one, for this user to answer. */
    fun lossQuestions(): List<LossQuestion>

    /**
     * The answer to the question about `device` that `by` asks (device
     * keys); one that marks a device lost needs the user's `yes`. Throws
     * [CoreException].
     */
    fun answerLoss(device: String, by: String, answer: LossAnswer, yes: Authorization?)

    /** The user says these devices, which syncs brought, are theirs. */
    fun areMine(devices: List<String>)

    /** What to ask before a device is marked lost. Throws [CoreException] when it isn't the user's any more. */
    fun lossAhead(device: String): LossAhead

    /**
     * Marks a device lost, and those of `also`, which the user says aren't
     * theirs, with their `yes`. Throws [CoreException].
     */
    fun markLost(device: String, also: List<String>, yes: Authorization)

    /** The devices marked lost on this phone that the user isn't done with. */
    fun lostDevices(): List<LostDevice>

    /** What is left to do about a device; null when it isn't marked lost. */
    fun lostDevice(device: String): LostDevice?

    /** The user is done with a device lost at `lost`. */
    fun lostHandled(device: String, lost: String)

    /** The devices removed from the user's that can still be marked lost. */
    fun removedDevices(): List<RemovedDevice>

    /** The git services the user has, by the servers on this phone. */
    fun gitSites(): List<GitSite>

    /** What starting over would take away. Throws [CoreException]. */
    fun startOverAhead(): StartOverAhead

    /**
     * Takes this phone's vault away for good, with the user's `yes`, and
     * starts the app again. Throws [CoreException], with the vault as it was.
     */
    fun startOver(yes: Authorization)
}

/**
 * The core's `PhoneDevice`: `device` makes it on first use (and may throw,
 * when its key can't be read now); `made` is it only once made, for what has
 * nothing to do without it (stopping, cancelling). Nothing here throws but
 * for that key, and `recognize` doesn't even then: it runs on NsdManager's
 * thread.
 */
class RustSync(
    private val device: () -> PhoneDevice,
    private val made: () -> PhoneDevice?,
    private val names: DeviceNames,
    private val identity: DeviceIdentity,
    private val keys: PhoneKeys,
    /** Where the vault goes when the user starts over ([StartOver.aside]). */
    private val aside: File,
    /** Starts the app again. */
    private val startAgain: () -> Unit,
    private val sites: () -> List<GitSite> = { emptyList() },
) : SyncBridge {
    override fun myDevices(here: List<String>) = device().myDevices(here)

    override fun presenceNames() = device().presenceNames()

    override fun recognize(services: List<FoundService>, networks: List<LocalNetwork>) =
        runCatching { device().recognize(services, networks) }.getOrDefault(emptyList())

    // The key goes along with the record the sync sends.
    override fun sync(device: FoundDevice, ui: SyncUi) = device().also { publishKey() }.sync(device, ui)

    override fun listen(networks: List<LocalNetwork>, ui: SyncUi) = device().also { publishKey() }.listen(networks, ui).toInt()

    override fun stopListening() {
        made()?.stopListening()
    }

    override fun cancel() {
        made()?.cancel()
    }

    override fun retireOld() {
        val old = identity.retiring()
        if (old.isEmpty()) return
        val device = device()
        // Kept for the next time: a record not retired yet, or one that failed.
        val handled =
            old.filter { key ->
                when (runCatching { device.retire(key) }.getOrNull()) {
                    Retirement.RETIRED, Retirement.NOT_NEEDED -> true
                    Retirement.NOT_YET, null -> false
                }
            }
        identity.retired(handled)
    }

    override fun publishKey() {
        // Never in a sync's way: a key that can't be made or written now
        // goes with a later sync.
        runCatching {
            val key = keys.create() as? PhoneKeyState.Ready ?: return
            device().putSshKey(key.publicKey)
        }
    }

    override fun lossQuestions() = device().lossQuestions()

    override fun answerLoss(device: String, by: String, answer: LossAnswer, yes: Authorization?) =
        device().answerLoss(device, by, answer, yes)

    override fun areMine(devices: List<String>) = device().areMine(devices)

    override fun lossAhead(device: String) = device().lossAhead(device)

    override fun markLost(device: String, also: List<String>, yes: Authorization) = device().markLost(device, also, yes)

    override fun lostDevices() = device().lostDevices()

    override fun lostDevice(device: String) = device().lostDevice(device)

    override fun lostHandled(device: String, lost: String) = device().lostHandled(device, lost)

    override fun removedDevices() = device().removedDevices()

    override fun gitSites() = sites()

    override fun startOverAhead() = device().startOverAhead()

    override fun startOver(yes: Authorization) {
        device().startOver(aside.path, yes)
        // At once, whatever becomes of the screen: this phone's old keys
        // aren't to be used with another vault.
        startAgain()
    }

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

/** The question about a lost device the user is answering. */
data class LossState(
    val question: LossQuestion,
    /** The core checks the answer. */
    val sending: Boolean = false,
    /** Why the last answer didn't count. */
    @param:StringRes val error: Int? = null,
)

/** A device the user is about to mark lost. */
data class MarkState(
    val ahead: LossAhead,
    /** The core checks the user's yes. */
    val sending: Boolean = false,
    /** Why the last one didn't count. */
    @param:StringRes val error: Int? = null,
)

/** What is left to do about a device marked lost, opened. */
data class LostState(val device: LostDevice, val gitSites: List<GitSite>)

/** The user is about to start over on this phone. */
data class StartOverState(
    /** What goes for good with the vault, and who has the rest. */
    val ahead: StartOverAhead,
    /** The core checks the user's yes; once it went through, the app starts again. */
    val sending: Boolean = false,
    /** Why the last one didn't count. */
    @param:StringRes val error: Int? = null,
)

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
    /** The new computer this phone gave its vault to, which is to sync with it now. */
    val waitingFor: String? = null,
    val sync: SyncState = SyncState.Idle,
    /** Automatic sync is on. */
    val auto: Boolean = false,
    /** What the user's other devices say of a lost one, still to be answered. */
    val questions: List<LossQuestion> = emptyList(),
    /** The one of them the user opened. */
    val loss: LossState? = null,
    /** The devices marked lost here that the user isn't done with. */
    val left: List<LostDevice> = emptyList(),
    /** The devices removed that can still be marked lost. */
    val removed: List<RemovedDevice> = emptyList(),
    /** The device the user is about to mark lost. */
    val mark: MarkState? = null,
    /** The lost device the user looks at. */
    val lost: LostState? = null,
    /** The user is about to start over. */
    val startOver: StartOverState? = null,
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
 *
 * Automatic syncs ([auto]) never take the phone's one turn from what this
 * screen shows: a sync by hand waits for one in its way, and while a sync
 * shows here a computer's is hung up on. A computer's automatic sync shows
 * nothing here and is no use of the vault; the rows say what it left.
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
    private val firstSync: FirstSyncWait = FirstSyncWait(),
    private val firstSyncMs: Long = FIRST_SYNC_MS,
    /** Whether the sync history's record `id` is undone, every part of it. */
    private val undone: (String) -> Boolean = { false },
    private val auto: AutoControl = AutoControl.NONE,
) : ViewModel() {
    private val state = MutableStateFlow(DevicesState(auto = auto.on.value))
    val uiState: StateFlow<DevicesState> = state.asStateFlow()

    private val notices = Channel<Notice>(Channel.BUFFERED)
    val notice: Flow<Notice> = notices.receiveAsFlow()

    private val talk = Conversation()
    private var presence: Job? = null

    /** Ends the wait for a new computer's first sync when its time is up. */
    private var waitTimer: Job? = null

    /** A sync by hand waiting for an automatic sync in its way: cancelling stops the wait. */
    private var turnWait: Job? = null

    /** This screen holds automatic syncs: a sync shows. */
    private var holding = false

    init {
        viewModelScope.launch {
            auto.on.drop(1).collect { on ->
                state.update { it.copy(auto = on) }
                readRows()
            }
        }
        // What an automatic sync left: the rows say it.
        viewModelScope.launch { auto.ended.collect { readRows() } }
        viewModelScope.launch {
            state.map { it.sync != SyncState.Idle }.distinctUntilChanged().collect { shown ->
                if (shown != holding) {
                    holding = shown
                    auto.hold(Hold.SYNC, shown)
                }
            }
        }
        viewModelScope.launch {
            state.map { it.reachable }.distinctUntilChanged().collect { auto.reachable(it) }
        }
        // A computer this phone just gave its vault to syncs with it next:
        // the screen says so for a while, the phone reachable meanwhile.
        viewModelScope.launch {
            firstSync.computer.collect { computer ->
                state.update { it.copy(waitingFor = computer?.name) }
                waitTimer?.cancel()
                waitTimer =
                    computer?.let {
                        viewModelScope.launch(io) {
                            delay(firstSyncMs)
                            firstSync.done()
                        }
                    }
            }
        }
    }

    /** The user stops waiting for the new computer's first sync. */
    fun stopWaiting() {
        firstSync.done()
    }
    /** What keeps the vault awake, and the sync it does it for. */
    private val awake = AtomicReference<Pair<Long, Job>?>(null)

    /** One presence step at a time: a late one of a screen left finds it left. */
    private val presenceLock = Mutex()

    /** The screen is on: load the list, then look for the user's devices and be found, if the phone may. */
    fun show() {
        viewModelScope.launch { reload() }
        viewModelScope.launch { forgetUndone() }
        state.update { it.copy(onLocalNetwork = networks.onLocalNetwork()) }
        if (!access.granted()) {
            state.update { it.copy(needsPermission = true, reachable = false) }
            return
        }
        state.update { it.copy(needsPermission = false, denied = false) }
        look()
    }

    /**
     * The user turned automatic sync on or off. On, it needs the local
     * network: Android 17 asks for it now, if it wasn't allowed.
     */
    fun setAuto(on: Boolean) {
        auto.setOn(on)
        if (on && !access.granted()) state.update { it.copy(needsPermission = true) }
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
                // NsdManager's thread: nothing may be thrown here.
                val found = runCatching { bridge.recognize(services, networks.current()) }.getOrDefault(emptyList())
                val before = state.value.found.keys
                state.update { it.copy(found = found.associateBy { device -> device.key }) }
                // A device came or went: what its row says may change.
                if (state.value.found.keys != before) viewModelScope.launch { readRows() }
            },
            onDenied = { state.update { it.copy(denied = true, reachable = false) } },
        )
        presence?.cancel()
        // Off the main thread throughout: the core and NsdManager are called
        // from here, and the wait is in real time.
        presence =
            viewModelScope.launch(io) {
                var announced = emptyList<String>()
                var port: Int? = null
                // The names Android confirmed it announces; whether it refused the last ones.
                val registered = AtomicReference(emptyList<String>())
                val refused = AtomicBoolean(false)
                try {
                    while (isActive) {
                        presenceLock.withLock {
                            if (!isActive) return@withLock
                            // Refused: announced again.
                            if (refused.getAndSet(false)) announced = emptyList()
                            val names = runCatching { bridge.presenceNames() }.getOrDefault(emptyList())
                            if (names.isNotEmpty() && port == null) {
                                port = runCatching { bridge.listen(networks.current(), talk) }.getOrNull()
                                // Left meanwhile: what this opened closes.
                                if (!isActive) {
                                    if (port != null) runCatching { bridge.stopListening() }
                                    return@withLock
                                }
                            }
                            val at = port
                            if (names != announced && at != null) {
                                if (names.isNotEmpty()) {
                                    registered.set(emptyList())
                                    discovery.announce(names, at) { ok ->
                                        if (ok) registered.set(names) else refused.set(true)
                                        if (isActive) state.update { it.copy(reachable = ok) }
                                    }
                                } else {
                                    discovery.withdraw()
                                    registered.set(emptyList())
                                }
                                announced = names
                                if (!isActive) {
                                    discovery.withdraw()
                                    return@withLock
                                }
                            }
                            state.update {
                                it.copy(
                                    reachable = names.isNotEmpty() && registered.get() == names,
                                    onLocalNetwork = networks.onLocalNetwork(),
                                )
                            }
                        }
                        delay(presenceCheckMs)
                    }
                } finally {
                    registered.set(emptyList())
                }
            }
    }

    /** The user left the screen: [hide], and no more waiting for a new computer's first sync. */
    fun leave() {
        hide()
        firstSync.done()
    }

    /** The screen is off: stop looking and being found. A sync going on goes on. */
    fun hide() {
        presence?.cancel()
        presence = null
        discovery.stop()
        discovery.withdraw()
        runCatching { bridge.stopListening() }
        state.update { it.copy(reachable = false, found = emptyMap()) }
    }

    private suspend fun reload() {
        val here = state.value.found.keys.toList()
        val read =
            withContext(io) {
                runCatching { bridge.myDevices(here) }.onSuccess { devices ->
                    if (devices.any { it.`this` }) {
                        // One of the user's devices again with a new key: the
                        // old key's record goes.
                        runCatching { bridge.retireOld() }
                        bridge.publishKey()
                    }
                }
            }
        val losses = readLosses()
        state.update {
            read.fold(
                onSuccess = { devices -> it.copy(devices = devices, loaded = true, keyProblem = null).with(losses) },
                onFailure = { error ->
                    when (error) {
                        is CoreException -> it.copy(devices = emptyList(), loaded = false)
                        else -> it.copy(devices = emptyList(), loaded = false, keyProblem = error.message ?: error.toString())
                    }
                },
            )
        }
    }

    /** What the rows say, read again: a device came or went, an automatic sync ended. */
    private suspend fun readRows() {
        val here = state.value.found.keys.toList()
        val losses = readLosses()
        withContext(io) { runCatching { bridge.myDevices(here) } }
            .onSuccess { devices -> state.update { it.copy(devices = devices).with(losses) } }
    }

    /** What the screen shows of lost devices next to the user's. */
    private class Losses(
        val questions: List<LossQuestion>,
        val left: List<LostDevice>,
        val removed: List<RemovedDevice>,
        /** The one the user looks at, read again. */
        val open: LostDevice?,
    )

    private suspend fun readLosses(): Losses {
        val open = state.value.lost?.device
        return withContext(io) {
            Losses(
                questions = runCatching { bridge.lossQuestions() }.getOrDefault(emptyList()),
                left = runCatching { bridge.lostDevices() }.getOrDefault(emptyList()),
                removed = runCatching { bridge.removedDevices() }.getOrDefault(emptyList()),
                open = open?.let { runCatching { bridge.lostDevice(it.key) }.getOrNull() },
            )
        }
    }

    private fun DevicesState.with(losses: Losses) =
        copy(
            questions = losses.questions,
            left = losses.left,
            removed = losses.removed,
            lost = losses.open?.takeIf { it.key == lost?.device?.key }?.let { lost?.copy(device = it) } ?: lost,
        )

    /** The user opened a question about a lost device. */
    fun openLoss(question: LossQuestion) = state.update { it.copy(loss = LossState(question)) }

    /** The user leaves the question for later. */
    fun closeLoss() = state.update { if (it.loss?.sending == true) it else it.copy(loss = null) }

    /** Neither device of the question is lost. */
    fun keepBoth() = answer(LossAnswer.NEITHER, null)

    /**
     * `lost` is, confirmed with the fingerprint slot's key, which Keystore
     * released after the fingerprint (copied here; the caller wipes its own).
     */
    fun markLostWithKey(lost: LossAnswer, slotId: String, key: ByteArray) = answer(lost, Authorization.DeviceKey(slotId, key.copyOf()))

    /** `lost` is, confirmed with the master password. */
    fun markLostWithPassword(lost: LossAnswer, password: String) = answer(lost, Authorization.MasterPassword(password))

    private fun answer(answer: LossAnswer, yes: Authorization?) {
        var asked: LossQuestion? = null
        state.update {
            val loss = it.loss
            asked = loss?.takeIf { !loss.sending }?.question
            if (asked == null) it else it.copy(loss = loss?.copy(sending = true, error = null))
        }
        // A second tap, or the question went: nothing to answer.
        val question = asked ?: return wipe(yes)
        withYes(yes, { bridge.answerLoss(question.device.key, question.by.key, answer, yes) }) { failure ->
            // Gone: answered already, or its devices changed meanwhile.
            val gone = failure?.coreCode == ErrorCode.NOT_FOUND
            if (failure != null && !gone) {
                state.update { it.copy(loss = it.loss?.copy(sending = false, error = messageFor(failure))) }
                return@withYes
            }
            auto.answered(setOf(question.by.key, question.device.key))
            if (gone) {
                notices.send(Notice.Text(R.string.loss_gone))
            } else {
                // The other devices hear of it, and a sync that waited goes on.
                auto.changed()
                when (answer) {
                    // Where it was marked first, the user has what is left to do.
                    LossAnswer.DEVICE -> notices.send(Notice.Text(R.string.loss_marked, question.device.name))
                    LossAnswer.BY -> return@withYes openLost(question.by)
                    LossAnswer.NEITHER -> {}
                }
            }
            // The list first: the question isn't in it when it shows again.
            readRows()
            state.update { it.copy(loss = null) }
        }
    }

    /** Runs `work` with the user's `yes`, then `after` with what it threw. The yes's key is wiped whatever becomes of the screen. */
    private fun withYes(yes: Authorization?, work: () -> Unit, after: suspend (Throwable?) -> Unit) {
        // At once, for the same reason.
        viewModelScope.launch(start = CoroutineStart.UNDISPATCHED) {
            val failure =
                try {
                    withContext(io) { runCatching(work).exceptionOrNull() }
                } finally {
                    wipe(yes)
                }
            onUse()
            after(failure)
        }
    }

    private fun wipe(yes: Authorization?) {
        (yes as? Authorization.DeviceKey)?.key?.fill(0)
    }

    /** The user says the device of `key` is lost: asks what goes with it first. */
    fun openMark(key: String) {
        viewModelScope.launch {
            withContext(io) { runCatching { bridge.lossAhead(key) } }
                .onSuccess { ahead -> state.update { if (it.mark == null) it.copy(mark = MarkState(ahead)) else it } }
                .onFailure {
                    notices.send(Notice.Text(messageFor(it)))
                    readRows()
                }
        }
    }

    /** The user leaves it unmarked. */
    fun closeMark() = state.update { if (it.mark?.sending == true) it else it.copy(mark = null) }

    /**
     * Marks the device lost, and those that syncs brought and the user says
     * aren't theirs (`notMine`), confirmed with the fingerprint slot's key
     * (copied here; the caller wipes its own).
     */
    fun markWithKey(notMine: Set<String>, slotId: String, key: ByteArray) =
        mark(notMine, Authorization.DeviceKey(slotId, key.copyOf()))

    /** [markWithKey], confirmed with the master password. */
    fun markWithPassword(notMine: Set<String>, password: String) = mark(notMine, Authorization.MasterPassword(password))

    private fun mark(notMine: Set<String>, yes: Authorization) {
        var asked: LossAhead? = null
        state.update {
            val mark = it.mark
            asked = mark?.takeIf { !mark.sending }?.ahead
            if (asked == null) it else it.copy(mark = mark?.copy(sending = true, error = null))
        }
        // A second tap: it is being marked.
        val ahead = asked ?: return wipe(yes)
        val (also, mine) = ahead.brought.map { it.key }.partition { it in notMine }
        withYes(yes, { bridge.markLost(ahead.device.key, also, yes) }) { failure ->
            if (failure != null) {
                // The user's devices changed meanwhile: what is asked is read again.
                val again =
                    if (failure.coreCode == ErrorCode.NOT_FOUND) {
                        withContext(io) { runCatching { bridge.lossAhead(ahead.device.key) }.getOrNull() }
                    } else {
                        ahead
                    }
                val why = if (again === ahead) messageFor(failure) else R.string.error_conflict
                state.update { it.copy(mark = again?.let { MarkState(again, error = why) }) }
                if (again == null) {
                    notices.send(Notice.Text(why))
                    readRows()
                }
                return@withYes
            }
            // Marked here, a question about one of them is answered too.
            val marked = also + ahead.device.key
            state.value.questions
                .map { setOf(it.by.key, it.device.key) }
                .filter { asked -> marked.any { it in asked } }
                .forEach(auto::answered)
            // The other devices hear of it.
            auto.changed()
            // Not listed again the next time.
            if (mine.isNotEmpty()) withContext(io) { runCatching { bridge.areMine(mine) } }
            openLost(ahead.device)
        }
    }

    /** What is left to do about `device`, just marked lost, or its notice where that can't be read. */
    private suspend fun openLost(device: DeviceKnown) {
        if (!showLost(device.key)) notices.send(Notice.Text(R.string.loss_marked, device.name))
    }

    /** The user goes on with a lost device. */
    fun openLeft(device: LostDevice) {
        viewModelScope.launch { showLost(device.key) }
    }

    private suspend fun showLost(key: String): Boolean {
        val lost =
            withContext(io) {
                runCatching { bridge.lostDevice(key) }.getOrNull()?.let { device ->
                    LostState(device, runCatching { bridge.gitSites() }.getOrDefault(emptyList()))
                }
            }
        // The list first, as it is when it shows again.
        readRows()
        state.update { it.copy(loss = null, mark = null, lost = lost) }
        return lost != null
    }

    /** The user leaves what is left to do for later. */
    fun closeLost() = state.update { it.copy(lost = null) }

    /** The user is done with a lost device, or skips the rest. */
    fun lostDone(device: LostDevice) {
        viewModelScope.launch {
            withContext(io) { runCatching { bridge.lostHandled(device.key, device.lost) } }
            readRows()
            state.update { it.copy(lost = null) }
        }
    }

    /** Shows what starting over on this phone takes away. */
    fun openStartOver() {
        viewModelScope.launch {
            withContext(io) { runCatching { bridge.startOverAhead() } }
                .onSuccess { ahead -> state.update { if (it.startOver == null) it.copy(startOver = StartOverState(ahead)) else it } }
                .onFailure { notices.send(Notice.Text(messageFor(it))) }
        }
    }

    /** The user keeps the phone as it is. */
    fun closeStartOver() = state.update { if (it.startOver?.sending == true) it else it.copy(startOver = null) }

    /** Starts over, confirmed with the fingerprint slot's key (copied here; the caller wipes its own). */
    fun startOverWithKey(slotId: String, key: ByteArray) = startOver(Authorization.DeviceKey(slotId, key.copyOf()))

    /** [startOverWithKey], confirmed with the master password. */
    fun startOverWithPassword(password: String) = startOver(Authorization.MasterPassword(password))

    private fun startOver(yes: Authorization) {
        var asked = false
        state.update {
            val start = it.startOver
            asked = start != null && !start.sending
            if (asked) it.copy(startOver = start?.copy(sending = true, error = null)) else it
        }
        // A second tap: it is under way.
        if (!asked) return wipe(yes)
        withYes(yes, { bridge.startOver(yes) }) { failure ->
            // Else the app is starting again.
            if (failure != null) {
                state.update { it.copy(startOver = it.startOver?.copy(sending = false, error = messageFor(failure))) }
            }
        }
    }

    /** The user says the device of `key`, which came through a device that is lost now, is theirs. */
    fun isMine(key: String) {
        viewModelScope.launch {
            withContext(io) { runCatching { bridge.areMine(listOf(key)) } }
            readRows()
        }
    }

    /** Syncs with the device of `key`, found on the network. */
    fun sync(key: String) {
        val device = state.value.found[key] ?: return
        if (state.value.sync.busy) return
        state.update { it.copy(sync = SyncState.Running(null, incoming = false)) }
        val token = talk.begin()
        // An automatic sync in the way (this phone's, or a computer's): this
        // one waits for it, instead of failing as busy. Cancel stops the
        // wait from now on.
        val attempt =
            viewModelScope.async {
                auto.take(busy = { it is SyncEnd.Failed && it.reason == Failure.BUSY }) {
                    withContext(io) { syncWith(device) }
                }
            }
        turnWait = attempt
        viewModelScope.launch {
            val end =
                try {
                    attempt.await()
                } catch (_: CancellationException) {
                    SyncEnd.Failed(null, Failure.CANCELLED)
                }
            if (turnWait === attempt) turnWait = null
            finished(end, token, key)
        }
    }

    private fun syncWith(device: FoundDevice): SyncEnd =
        try {
            bridge.sync(device, talk)
        } catch (error: CoreException) {
            SyncEnd.Failed(null, Failure.BROKEN)
        } catch (error: Exception) {
            // This phone's device key couldn't be read.
            state.update { it.copy(keyProblem = error.message ?: error.toString()) }
            SyncEnd.Failed(null, Failure.CANCELLED)
        }

    /**
     * The sync of `token` ended. A sync that began since (one of the user's
     * devices connected as soon as this one's turn was over) keeps the
     * screen; this one's result isn't shown over it. `peerKey` is the device's
     * key, when this phone began it.
     */
    private suspend fun finished(end: SyncEnd, token: Long, peerKey: String? = null) {
        // Whatever still waits for this user's answer gets "no": the sync is over.
        talk.end(token)
        // The list and the vault's screens first, then how it ended.
        onUse()
        reload()
        onChanged()
        // The new computer this phone gave its vault to has synced with it:
        // that computer by its key, not any device of the same name.
        if (end is SyncEnd.Synced && end.peerKey == firstSync.computer.value?.key) firstSync.done()
        if (talk.running()) return
        state.update {
            // The sync ended on a question about a lost device: that instead
            // of a failure.
            val question =
                it.questions.firstOrNull { asks ->
                    listOf(asks.by, asks.device).any { one -> if (peerKey != null) one.key == peerKey else one.name == end.peerName }
                } ?: it.questions.firstOrNull()
            if (end is SyncEnd.Failed && end.reason == Failure.LOSS_ASKED && question != null) {
                return@update it.copy(sync = SyncState.Idle, loss = it.loss ?: LossState(question))
            }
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

    /** This user's choices on the review; null cancels the sync. A second tap, after the review went, is nothing. */
    fun decide(choices: SyncChoices?) {
        val review = state.value.sync as? SyncState.Review ?: return
        state.update { it.copy(sync = SyncState.Running(review.peer, incoming = false)) }
        talk.answer(Question.REVIEW, choices)
    }

    fun allowHosts(allow: Boolean) {
        if (state.value.sync !is SyncState.AskHosts) return
        talk.answer(Question.HOSTS, allow)
    }

    fun allowVariables(allow: Boolean) {
        if (state.value.sync !is SyncState.AskVariables) return
        talk.answer(Question.VARIABLES, allow)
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
        turnWait?.cancel()
        runCatching { bridge.cancel() }
    }

    /**
     * The summary's sync undone meanwhile (from its Undo, or the history):
     * it offers no Undo then. One undone in part still does.
     */
    private suspend fun forgetUndone() {
        val shown = state.value.sync as? SyncState.Done ?: return
        val record = shown.report.record ?: return
        if (!withContext(io) { runCatching { undone(record) }.getOrDefault(false) }) return
        state.update { now ->
            val sync = now.sync
            if (sync is SyncState.Done && sync.report.record == record) {
                now.copy(sync = sync.copy(report = sync.report.copy(record = null)))
            } else {
                now
            }
        }
    }

    fun dismiss() {
        state.update { if (it.sync.busy) it else it.copy(sync = SyncState.Idle) }
    }

    override fun onCleared() {
        leave()
        if (state.value.sync.busy) cancel()
        awake.getAndSet(null)?.second?.cancel()
        if (holding) auto.hold(Hold.SYNC, false)
        auto.reachable(false)
    }

    /** Keeps the vault from locking while the sync of `token` runs: a sync counts as use. */
    private fun keepAwake(token: Long) {
        val job =
            viewModelScope.launch(io) {
                while (isActive && talk.isCurrent(token)) {
                    onUse()
                    delay(keepAwakeMs)
                }
            }
        awake.getAndSet(token to job)?.second?.cancel()
    }

    /** The sync of `token` is over: what kept the vault awake for it stops, not one for a sync begun since. */
    private fun letSleep(token: Long) {
        val kept = awake.get() ?: return
        if (kept.first == token && awake.compareAndSet(kept, null)) kept.second.cancel()
    }

    /** What the core asks the user during a sync. */
    private enum class Question { REVIEW, HOSTS, VARIABLES }

    /** A question waiting for its answer. */
    private class Waiting(val question: Question, val answer: CompletableFuture<Any?>)

    /**
     * The core's questions during a sync, answered by the user on the main
     * thread: the core's thread waits here, never the main thread. Each
     * question has an answer of its own, given once and only to it: by the
     * user, or with "no" ([end]) when its sync is over or cancelled. A
     * question of a sync that is over is answered "no" at once. Each sync
     * has its own token, so a sync's end touches nothing of one begun since.
     */
    private inner class Conversation : SyncUi {
        private val waiting = AtomicReference<Waiting?>(null)
        private val tokens = AtomicLong(0)

        /** The token of the sync going on; 0 for none. */
        private val current = AtomicLong(0)

        /** The token of the sync a computer began, for its end. */
        @Volatile private var incoming = 0L

        /** A sync begins: its token. */
        fun begin(): Long {
            val token = tokens.incrementAndGet()
            current.set(token)
            keepAwake(token)
            return token
        }

        /** The sync of `token` is over, if it is the one going on: what waits for an answer gets "no". */
        fun end(token: Long) {
            letSleep(token)
            if (!current.compareAndSet(token, 0)) return
            waiting.getAndSet(null)?.answer?.complete(null)
        }

        /** A sync is going on. */
        fun running(): Boolean = current.get() != 0L

        /** The sync of `token` is the one going on. */
        fun isCurrent(token: Long): Boolean = current.get() == token

        /** Asks the user (`show`) and waits for the answer; null for "no". */
        private fun ask(question: Question, show: () -> Unit): Any? {
            val asked = Waiting(question, CompletableFuture())
            waiting.getAndSet(asked)?.answer?.complete(null)
            if (!running()) {
                // The sync ended before its question came.
                waiting.compareAndSet(asked, null)
                return null
            }
            onUse()
            show()
            return asked.answer.get()
        }

        /** The user's answer to `question`, if it is the one waiting. */
        fun answer(question: Question, value: Any?) {
            val asked = waiting.get() ?: return
            if (asked.question == question && waiting.compareAndSet(asked, null)) asked.answer.complete(value)
        }

        fun cancelQuestion() {
            waiting.getAndSet(null)?.answer?.complete(null)
        }

        override fun started(peer: String?, incoming: Boolean) {
            if (incoming) this.incoming = begin()
            onUse()
            state.update { it.copy(sync = SyncState.Running(peer, incoming)) }
        }

        override fun decide(peer: String, review: SyncReview): SyncChoices? =
            ask(Question.REVIEW) { state.update { it.copy(sync = SyncState.Review(peer, review)) } } as? SyncChoices

        override fun allowRiskyHosts(peer: String, hosts: List<RiskyHost>): Boolean {
            val allowed = ask(Question.HOSTS) { state.update { it.copy(sync = SyncState.AskHosts(peer, hosts)) } } == true
            state.update { if (it.sync is SyncState.AskHosts) it.copy(sync = SyncState.Running(peer, false)) else it }
            return allowed
        }

        override fun allowRiskyVariables(peer: String, environments: List<RiskyEnvironment>): Boolean {
            val allowed =
                ask(Question.VARIABLES) { state.update { it.copy(sync = SyncState.AskVariables(peer, environments)) } } == true
            state.update { if (it.sync is SyncState.AskVariables) it.copy(sync = SyncState.Running(peer, false)) else it }
            return allowed
        }

        override fun ended(end: SyncEnd) {
            // A sync a computer began: no answer waits past it.
            val token = incoming
            end(token)
            viewModelScope.launch { finished(end, token) }
        }

        // Nothing shows here (no sync, no summary) and nothing else holds them.
        override fun takesAuto(): Boolean = state.value.sync == SyncState.Idle && auto.answer()

        override fun autoEnded(end: SyncEnd) = auto.heard(end)
    }

    companion object {
        /** How often the presence name is looked at: it changes every ten minutes. */
        const val PRESENCE_CHECK_MS = 30_000L

        /** How often a sync counts as use: well within the shortest time the vault locks after. */
        const val KEEP_AWAKE_MS = 15_000L

        /** How long the phone waits, reachable, for a new computer's first sync. */
        const val FIRST_SYNC_MS = 5 * 60_000L
    }
}

/** The name of the device a sync was with, if it got that far. */
private val SyncEnd.peerName: String?
    get() =
        when (this) {
            is SyncEnd.Synced -> peer
            is SyncEnd.Failed -> peer
        }

/** A sync is going on, or waits for the user. */
val SyncState.busy: Boolean
    get() =
        this is SyncState.Running || this is SyncState.Review || this is SyncState.AskHosts || this is SyncState.AskVariables
