package dev.sshkeymanager.android.devices

import dev.sshkeymanager.android.core.AutoNext
import dev.sshkeymanager.android.core.Failure
import dev.sshkeymanager.android.core.FoundDevice
import dev.sshkeymanager.android.core.FoundService
import dev.sshkeymanager.android.core.LocalNetwork
import dev.sshkeymanager.android.core.LossQuestion
import dev.sshkeymanager.android.core.PhoneDevice
import dev.sshkeymanager.android.core.RiskyEnvironment
import dev.sshkeymanager.android.core.RiskyHost
import dev.sshkeymanager.android.core.SyncChoices
import dev.sshkeymanager.android.core.SyncEnd
import dev.sshkeymanager.android.core.SyncReport
import dev.sshkeymanager.android.core.SyncReview
import dev.sshkeymanager.android.core.SyncUi
import dev.sshkeymanager.android.device.Networks
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.filter
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.merge
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/** The switch, kept for the next start. */
interface AutoSyncSetting {
    var autoSync: Boolean
}

/**
 * What automatic syncs ask of the core (`PhoneDevice`); tests stand in for
 * it. Nothing here throws.
 */
interface AutoBridge {
    /** The switch, as the user set it (`byUser`) or as the app found it at its start. */
    fun setOn(on: Boolean, byUser: Boolean)

    /** The user's devices among the services found; only while the switch is on. */
    fun recognize(services: List<FoundService>, networks: List<LocalNetwork>): List<FoundDevice>

    fun present(found: List<FoundDevice>)

    /** The user changed something here; only while the switch is on. */
    fun changed()

    fun next(): AutoNext

    /** Blocks until the sync ends. */
    fun sync(device: FoundDevice, ui: SyncUi): SyncEnd

    fun reachable(reachable: Boolean)

    /** Stops the sync going on here, at its next step. */
    fun cancel()

    /** What the user's other devices say of a lost one, for this user to answer. */
    fun lossQuestions(): List<LossQuestion>
}

/**
 * The core's `PhoneDevice`. Nothing makes it (no device key is read, no
 * identity made) unless the switch is on: [made] is it only once made.
 */
class RustAuto(private val device: () -> PhoneDevice, private val made: () -> PhoneDevice?) : AutoBridge {
    override fun setOn(on: Boolean, byUser: Boolean) {
        runCatching { (if (on) device() else made())?.setAutoSync(on, byUser) }
    }

    override fun recognize(services: List<FoundService>, networks: List<LocalNetwork>) =
        runCatching { device().recognize(services, networks) }.getOrDefault(emptyList())

    override fun present(found: List<FoundDevice>) {
        runCatching { made()?.autoPresent(found) }
    }

    override fun changed() {
        runCatching { device().autoChanged() }
    }

    override fun next(): AutoNext = runCatching { made()?.autoNext() }.getOrNull() ?: AutoNext.Idle

    override fun sync(device: FoundDevice, ui: SyncUi): SyncEnd =
        runCatching { device().autoSync(device, ui) }.getOrElse { SyncEnd.Failed(null, Failure.BROKEN) }

    override fun reachable(reachable: Boolean) {
        runCatching { made()?.setAutoReachable(reachable) }
    }

    override fun cancel() {
        runCatching { made()?.cancel() }
    }

    override fun lossQuestions() = runCatching { made()?.lossQuestions() }.getOrNull().orEmpty()
}

/**
 * What the user looks at, which no automatic sync takes the phone's one
 * turn from (docs/auto-sync.md, section 3): none starts meanwhile, and a
 * computer's is hung up on, which the computer takes for busy.
 */
enum class Hold {
    /** A sync on the Devices screen: running, its review, its summary. */
    SYNC,

    /** A computer's code being scanned: adding this phone again, setting up a new computer. Stops one running. */
    CODE,

    /** An Undo's preview, and the Undo. */
    UNDO,

    /** A sync by hand or an Undo waiting for an automatic sync to end. */
    WAITING,
}

/** After an automatic sync: what a snackbar tells the user. */
sealed interface AutoNotice {
    /** It changed `changes` things here; `record` is its record in the sync history, for Undo… */
    data class Synced(val peer: String, val changes: Int, val record: String?) : AutoNotice

    /** It changed nothing here, but changes from `peer` wait for the user. */
    data class Waits(val peer: String) : AutoNotice

    /** `by` says that `device` is lost: syncs with both wait for the user's answer. */
    data class Asks(val by: String, val device: String) : AutoNotice
}

/** What the user starts that needs the phone's one turn: a sync by hand, an Undo. */
interface UserTurn {
    /**
     * Runs `work`, again while it is refused as `busy` by an automatic
     * sync in its way (usually seconds); after [AutoSync.WAY_MS] that one
     * is stopped, at its next step. Returns `work`'s last result.
     */
    suspend fun <T> take(busy: (T) -> Boolean, work: suspend () -> T): T

    companion object {
        /** No automatic syncs: `work`, once. */
        val NONE: UserTurn =
            object : UserTurn {
                override suspend fun <T> take(busy: (T) -> Boolean, work: suspend () -> T): T = work()
            }
    }
}

/** What the Devices screen asks of automatic syncs; [AutoSync] is it. */
interface AutoControl : UserTurn {
    val on: StateFlow<Boolean>

    /** Every automatic sync that ended: what the rows say may have changed. */
    val ended: Flow<Unit>

    /** The user turned the switch. */
    fun setOn(on: Boolean)

    /** The user changed something here, for the other devices to get. */
    fun changed()

    /** The user answered the question about the two devices of these keys: a later one is told of again. */
    fun answered(devices: Set<String>)

    fun hold(hold: Hold, held: Boolean)

    /**
     * A computer's automatic sync asks to go on, once it has the phone's
     * turn: whether it may. If so, it runs until [heard]; a code being
     * scanned stops it.
     */
    fun answer(): Boolean

    /** A computer's automatic sync ended. */
    fun heard(end: SyncEnd)

    /** Whether the user's devices can reach this phone now: its Devices screen listens and is announced. */
    fun reachable(reachable: Boolean)

    companion object {
        /** Off, and never on: for screens shown without automatic syncs. */
        val NONE: AutoControl =
            object : AutoControl, UserTurn by UserTurn.NONE {
                override val on: StateFlow<Boolean> = MutableStateFlow(false)
                override val ended: Flow<Unit> = MutableSharedFlow()

                override fun setOn(on: Boolean) = Unit

                override fun changed() = Unit

                override fun answered(devices: Set<String>) = Unit

                override fun hold(hold: Hold, held: Boolean) = Unit

                override fun answer() = false

                override fun heard(end: SyncEnd) = Unit

                override fun reachable(reachable: Boolean) = Unit
            }
    }
}

/**
 * Syncing automatically with the user's devices (docs/auto-sync.md,
 * section 5): only while the switch is on, the app on screen and the vault
 * unlocked. When the vault unlocks, when the app comes to the front (if it
 * last looked more than [againMs] ago, or a change is still to go) and
 * [quietMs] after a change here, it looks for the user's devices for
 * [windowMs] (on till then for a device found that is due within
 * [waitMs]) and syncs with each that is due (the core's schedule says
 * which), one at a time; then it stops looking. A trigger while it looks
 * has it ask the core again and look on for [windowMs] from then. Never in the background:
 * leaving the screen or locking stops what runs, and what was due stays
 * due for the next time. Nothing is asked of the user; a [AutoNotice] says
 * what changed. An automatic sync doesn't count as use.
 *
 * Everything here runs on [scope]'s thread (the main thread); the core is
 * called on [io].
 */
class AutoSync(
    private val bridge: AutoBridge,
    private val discovery: Discovery,
    private val networks: Networks,
    private val access: LocalNetworkAccess,
    private val setting: AutoSyncSetting,
    private val scope: CoroutineScope,
    private val io: CoroutineDispatcher,
    /** An automatic sync changed the vault: what shows it reads it again. */
    private val onChanged: suspend () -> Unit,
    /** Milliseconds, as [delay] counts them: `SystemClock.elapsedRealtime`. */
    private val clock: () -> Long,
    private val windowMs: Long = WINDOW_MS,
    private val againMs: Long = AGAIN_MS,
    private val quietMs: Long = QUIET_MS,
    private val waitMs: Long = WAIT_MS,
    private val wayMs: Long = WAY_MS,
    private val stopMs: Long = STOP_MS,
    private val retryMs: Long = RETRY_MS,
    /** Calls into the core in the order made; a sync and a cancel go apart, on [io]. */
    private val calls: CoroutineDispatcher = io.limitedParallelism(1),
) : AutoControl {
    private val switch = MutableStateFlow(setting.autoSync)
    override val on: StateFlow<Boolean> = switch.asStateFlow()

    private val endings = MutableSharedFlow<Unit>(extraBufferCapacity = 1, onBufferOverflow = BufferOverflow.DROP_OLDEST)
    override val ended: Flow<Unit> = endings.asSharedFlow()

    private val told = MutableSharedFlow<AutoNotice>(extraBufferCapacity = 4, onBufferOverflow = BufferOverflow.DROP_OLDEST)

    /** What to tell the user, as it comes; nothing is kept for later. */
    val notices: SharedFlow<AutoNotice> = told.asSharedFlow()

    @Volatile private var unlocked = false

    @Volatile private var front = false

    /** What holds automatic syncs, each with how many hold it so. */
    private val holds = MutableStateFlow<Map<Hold, Int>>(emptyMap())

    /** An automatic sync this phone started is running. */
    @Volatile private var syncing = false

    /** A computer's automatic sync is running. */
    @Volatile private var answering = false

    private var window: Job? = null
    private var quiet: Job? = null

    /** The look going on, until it stops asking the core: a trigger then has it ask again. */
    private var asking: Job? = null

    /** When the look going on ends. */
    private var until = 0L

    /** Counts the triggers that came while a look went on: each has it ask the core again. */
    private val pokes = MutableStateFlow(0)

    /** When the last look that ran its course ended. */
    private var lookedAt: Long? = null

    /** When the latest change was made that no look has covered yet. */
    private var changeAt: Long? = null

    /** A look was wanted while something held automatic syncs. */
    private var wanted = false

    /** The devices told of changes that wait, since the vault unlocked: once each. */
    private val toldWaits = mutableSetOf<String>()

    /** The questions about a lost device told of, by the keys of its two devices, since the vault unlocked: once until the answer. */
    private val toldAsks = mutableSetOf<Set<String>>()

    override fun setOn(on: Boolean) =
        post {
            if (switch.value == on) return@post
            setting.autoSync = on
            switch.value = on
            scope.launch(calls) { bridge.setOn(on, byUser = true) }
            // Turning it on starts no sync: the next trigger looks.
            if (!on) stop()
            endings.tryEmit(Unit)
        }

    /** The vault unlocked: look. */
    fun unlocked() =
        post {
            unlocked = true
            look()
        }

    /** The vault locked: stop. What was due stays due. */
    fun locked() =
        post {
            unlocked = false
            toldWaits.clear()
            toldAsks.clear()
            stop()
        }

    /** The app came on screen: look, unless it looked lately and nothing changed since. */
    fun foreground() =
        post {
            front = true
            val looked = lookedAt
            if (looked == null || clock() - looked >= againMs || changeAt != null) look()
        }

    /** The app left the screen: stop. */
    fun background() =
        post {
            front = false
            stop()
        }

    /** The user changed something here (the vault, an Undo, a server key): look once it has been quiet. */
    override fun changed() =
        post {
            if (!switch.value) return@post
            changeAt = clock()
            scope.launch(calls) { bridge.changed() }
            quiet?.cancel()
            quiet =
                scope.launch {
                    delay(quietMs)
                    quiet = null
                    look()
                }
        }

    override fun answered(devices: Set<String>) = post { toldAsks.remove(devices) }

    override fun hold(hold: Hold, held: Boolean) =
        post {
            holds.update { now ->
                val count = (now[hold] ?: 0) + if (held) 1 else -1
                if (count > 0) now + (hold to count) else now - hold
            }
            // Pairing needs the phone's turn: an automatic sync, this
            // phone's or a computer's, stops at its next step.
            if (held && hold == Hold.CODE && (syncing || answering)) scope.launch(io) { bridge.cancel() }
            if (!held() && wanted) look()
        }

    /** Whether a computer's automatic sync may go on now. */
    fun takes(): Boolean = goesOn() && !syncing

    override fun answer(): Boolean = takes().also { if (it) answering = true }

    /**
     * Whether an automatic sync may go on: the switch on, the app on screen,
     * the vault unlocked, nothing held. Read on any thread: what changes it
     * is set before a sync is stopped.
     */
    private fun goesOn() = switch.value && unlocked && front && !held()

    override fun heard(end: SyncEnd) {
        answering = false
        scope.launch { after(end) }
    }

    override fun reachable(reachable: Boolean) =
        post { scope.launch(calls) { bridge.reachable(reachable) } }

    override suspend fun <T> take(busy: (T) -> Boolean, work: suspend () -> T): T {
        hold(Hold.WAITING, true)
        try {
            val start = clock()
            var stopped = false
            while (true) {
                val result = work()
                val waited = clock() - start
                if (!busy(result) || waited >= wayMs + stopMs) return result
                if (waited >= wayMs && !stopped) {
                    // Too long: stopped as a cancel stops one, at its next step.
                    stopped = true
                    withContext(io) { bridge.cancel() }
                }
                delay(retryMs)
            }
        } finally {
            hold(Hold.WAITING, false)
        }
    }

    private fun held() = holds.value.isNotEmpty()

    /** Looks for the user's devices for [windowMs], and syncs with those due; once at a time. */
    private fun look() {
        if (asking?.isActive == true) {
            // A trigger while it looks (a change, the app to the front): the
            // look asks the core again and goes on for as long as a new one would.
            // One that is ending asks no more: then another starts after it.
            until = maxOf(until, clock() + windowMs)
            pokes.value++
            return
        }
        if (!switch.value || !unlocked || !front) return
        if (held()) {
            wanted = true
            return
        }
        // Never asks on its own: the switch asked when it turned on.
        if (!access.granted() || !networks.onLocalNetwork()) return
        wanted = false
        until = clock() + windowMs
        // A look just stopped ends first: its end stops browsing.
        val previous = window
        val look =
            scope.launch(start = CoroutineStart.LAZY) {
                previous?.join()
                val found = MutableStateFlow<List<FoundDevice>>(emptyList())
                var done = false
                try {
                    discovery.start(
                        // NsdManager's thread.
                        onChange = { services -> found.value = bridge.recognize(services, networks.current()) },
                        onDenied = {},
                    )
                    syncDue(found)
                    done = true
                } finally {
                    if (asking === coroutineContext[Job]) asking = null
                    discovery.stop()
                    // Only a look that ran its course counts: one cut short
                    // (the app left at once) has the next front look again.
                    if (done) {
                        val now = clock()
                        lookedAt = now
                        // A change this look covered: its quiet time passed while it looked.
                        if (changeAt?.let { it + quietMs <= now } == true) changeAt = null
                        if (held()) wanted = true
                    }
                    withContext(NonCancellable + calls) { bridge.present(emptyList()) }
                }
            }
        window = look
        asking = look
        look.start()
    }

    private suspend fun syncDue(found: StateFlow<List<FoundDevice>>) {
        while (true) {
            val here = found.value
            val holding = holds.value
            val poked = pokes.value
            withContext(calls) { bridge.present(here) }
            val left = until - clock()
            if (left <= 0) return
            val next = if (holding.isNotEmpty()) AutoNext.Idle else withContext(calls) { bridge.next() }
            val due = (next as? AutoNext.Sync)?.let { sync -> here.firstOrNull { it.key == sync.key } }
            if (due != null) {
                syncWith(due)
                continue
            }
            val after = (next as? AutoNext.At)?.afterMs?.coerceAtMost(Long.MAX_VALUE.toULong())?.toLong()
            // A device here waits only for its time, such as the 2 minutes
            // between syncs with one device: looking on till then is how a
            // change made soon after a sync still goes while the app is open.
            // A second more, so the look is still on when the time comes.
            if (after != null && after <= waitMs) until = maxOf(until, clock() + after + SECOND_MS)
            val wait = minOf(after ?: Long.MAX_VALUE, until - clock())
            // Against what this pass read, not the next value: NsdManager may
            // have found a device while the core was being told.
            withTimeoutOrNull(wait) {
                merge(found.filter { it != here }, holds.filter { it != holding }, pokes.filter { it != poked }).first()
            }
        }
    }

    private suspend fun syncWith(device: FoundDevice) {
        // A sync started finishes, and is told of, even if the look stops meanwhile.
        withContext(NonCancellable) {
            syncing = true
            val end =
                try {
                    // Stopped before the core's thread got to it: not begun.
                    // Once it has begun, the core asks [silent] again when it
                    // has the phone's turn, as a stop until then is lost.
                    withContext(io) { if (goesOn()) bridge.sync(device, silent) else null }
                } finally {
                    syncing = false
                }
            end?.let { after(it) }
        }
    }

    /** An automatic sync ended, this phone's or a computer's: the screens, then the user. */
    private suspend fun after(end: SyncEnd) {
        if (end is SyncEnd.Synced) {
            val report = end.report
            val changes = report.changesHere()
            if (changes > 0) onChanged()
            val peer = end.peer
            val waits = report.deferred.toLong() + report.conflicts.toLong() > 0
            val notice =
                when {
                    peer == null -> null
                    changes > 0 -> AutoNotice.Synced(peer, changes, report.record)
                    waits && toldWaits.add(end.peerKey) -> AutoNotice.Waits(peer)
                    else -> null
                }
            notice?.let(told::tryEmit)
        } else if (end is SyncEnd.Failed && end.reason == Failure.LOSS_ASKED) {
            // The sync was with either of the two: the question says which is said to be lost.
            for (question in withContext(io) { bridge.lossQuestions() }) {
                if (toldAsks.add(setOf(question.by.key, question.device.key))) {
                    told.tryEmit(AutoNotice.Asks(question.by.name, question.device.name))
                }
            }
        }
        endings.tryEmit(Unit)
    }

    /** Stops looking, the quiet time's wait and a sync this phone started. */
    private fun stop() {
        quiet?.cancel()
        quiet = null
        window?.cancel()
        wanted = false
        cancelSync()
    }

    private fun cancelSync() {
        if (syncing) scope.launch(io) { bridge.cancel() }
    }

    private fun post(work: () -> Unit) {
        scope.launch { work() }
    }

    /**
     * Nobody watches an automatic sync this phone started: the core asks it
     * nothing but, once the sync has the phone's turn, whether it may go on.
     */
    private val silent =
        object : SyncUi {
            override fun started(peer: String?, incoming: Boolean) = Unit

            override fun decide(peer: String, review: SyncReview): SyncChoices? = null

            override fun allowRiskyHosts(peer: String, hosts: List<RiskyHost>) = false

            override fun allowRiskyVariables(peer: String, environments: List<RiskyEnvironment>) = false

            override fun ended(end: SyncEnd) = Unit

            override fun takesAuto() = goesOn()

            override fun autoEnded(end: SyncEnd) = Unit
        }

    companion object {
        /** How long a look lasts. */
        const val WINDOW_MS = 30_000L

        /** How far off a sync with a device found may be for a look to go on till then: the core's 2 minutes between syncs. */
        const val WAIT_MS = 2 * 60_000L

        private const val SECOND_MS = 1_000L

        /** Coming to the front looks again only this long after the last look. */
        const val AGAIN_MS = 2 * 60_000L

        /** How long after the last change it syncs: the core's quiet time. */
        const val QUIET_MS = 15_000L

        /** How long what the user started waits for an automatic sync before stopping it. */
        const val WAY_MS = 2 * 60_000L

        /** How long after that it is still refused before it says busy. */
        const val STOP_MS = 15_000L

        /** How often what the user started tries again meanwhile. */
        const val RETRY_MS = 500L
    }
}

/** How many things a sync changed on this phone: the vault's items, hosts and server keys. */
fun SyncReport.changesHere(): Int =
    listOf(hosts, logins, environments, shared, folders)
        .sumOf { it.added.toLong() + it.changed.toLong() + it.removed.toLong() }
        .plus(keysAdded.toLong())
        .coerceAtMost(Int.MAX_VALUE.toLong())
        .toInt()
