package dev.sshkeymanager.android.pairing

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import dev.sshkeymanager.android.core.Answer
import dev.sshkeymanager.android.core.Authorization
import dev.sshkeymanager.android.core.CodeKind
import dev.sshkeymanager.android.core.ConversationUi
import dev.sshkeymanager.android.core.CoreException
import dev.sshkeymanager.android.core.ErrorCode
import dev.sshkeymanager.android.core.Failure
import dev.sshkeymanager.android.core.LocalNetwork
import dev.sshkeymanager.android.core.PairingEnd
import dev.sshkeymanager.android.core.PhoneDevice
import dev.sshkeymanager.android.core.ScannedCode
import dev.sshkeymanager.android.core.Step
import dev.sshkeymanager.android.core.readCode
import dev.sshkeymanager.android.device.Networks
import dev.sshkeymanager.android.ui.coreCode
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** A computer's QR code the core read and checked; what it says stays in the core. */
interface CheckedCode {
    /** What the code is for: adding this phone, or giving a computer the vault. */
    val kind: CodeKind

    /** The device key of the code's computer, by which the phone knows it afterwards. */
    val key: String
}

/** What pairing asks of the core (`PhoneDevice`); tests stand in for it. */
interface PairingBridge {
    /** Reads a scanned text; throws `CoreException` (`INVALID_INPUT`, or `UNSUPPORTED` for a newer app's code). */
    fun read(text: String, networks: List<LocalNetwork>): CheckedCode

    /** Pairs with the code's computer; blocks until it ends. */
    fun pair(code: CheckedCode, ui: ConversationUi): PairingEnd

    /** Gives this phone's vault to the code's computer, which has none; blocks until it ends. */
    fun give(code: CheckedCode, ui: ConversationUi): PairingEnd

    /** Ends the pairing going on: it fails `CANCELLED`. */
    fun cancel()
}

/**
 * The core's `PhoneDevice`: `device` makes it on first use (and may throw,
 * when its key can't be read now); `made` is it only once made, for what has
 * nothing to do without it.
 */
class RustPairing(private val device: () -> PhoneDevice, private val made: () -> PhoneDevice?) : PairingBridge {
    private class Code(val code: ScannedCode) : CheckedCode {
        override val kind: CodeKind = code.kind()
        override val key: String = code.key()
    }

    override fun read(text: String, networks: List<LocalNetwork>): CheckedCode = Code(readCode(text, networks))

    override fun pair(code: CheckedCode, ui: ConversationUi): PairingEnd = device().pair((code as Code).code, ui)

    override fun give(code: CheckedCode, ui: ConversationUi): PairingEnd = device().give((code as Code).code, ui)

    // Nothing to cancel before the device was made.
    override fun cancel() {
        made()?.cancel()
    }
}

/** What was wrong with a scanned code. */
enum class WrongCode {
    /** Not an SSH Key Manager code, or one naming addresses off this network. */
    NOT_A_CODE,

    /** One from a newer version of the app. */
    NEWER,

    /** A computer's "Add a phone" code, scanned to set up a new computer. */
    ADD_CODE,

    /** A new computer's "Get it from my phone" code, scanned to add this phone. */
    JOIN_CODE,
}

/** Where adding this phone stands. */
sealed interface PairingState {
    /** What to do on the computer, and "Scan the code". */
    data object Intro : PairingState

    data class Scanning(val wrong: WrongCode? = null) : PairingState

    /** Under way: `computer` once it said who it is; `answered` once this user answered the code compare. */
    data class Working(val computer: String?, val step: Step, val answered: Boolean = false) : PairingState

    /** This phone has the computer's vault already: the user says whether it becomes one of their devices. */
    data class ConfirmAdded(val computer: String, val code: String) : PairingState

    /**
     * Giving the vault to `computer`: the user confirms with the fingerprint
     * or the master password, which the core checks; `wrong` once one didn't
     * check out.
     */
    data class Authorize(val computer: String, val wrong: Boolean) : PairingState

    /** `computer` (device key `key`) has this phone's vault now, and syncs with the phone next. */
    data class Given(val computer: String, val key: String) : PairingState

    /** This phone, which had the vault, is one of the user's devices now. */
    data class Added(val computer: String) : PairingState

    data class Failed(val reason: Failure) : PairingState

    /** This phone's device key couldn't be read: `cause` says why. */
    data class KeyUnreadable(val cause: String) : PairingState
}

/**
 * Adding this phone by a computer's QR code, or (`giving`) giving a new
 * computer this phone's vault by its code. The conversation runs in the
 * core on [io], one call that blocks until it ends; the core asks the user
 * through [Conversation]. A vault that came waits in the core for this
 * phone's master password: [onReceived] reads the vault's state again, and
 * the app moves on to the screen that says what came.
 */
class PairingViewModel(
    private val bridge: PairingBridge,
    private val networks: Networks,
    private val onReceived: suspend () -> Unit,
    private val io: CoroutineDispatcher = Dispatchers.IO,
    private val giving: Boolean = false,
) : ViewModel() {
    private val state = MutableStateFlow<PairingState>(PairingState.Intro)
    val uiState: StateFlow<PairingState> = state.asStateFlow()

    @Volatile private var conversation: Conversation? = null

    fun scan() {
        state.value = PairingState.Scanning()
    }

    /** A text the camera found; ignored unless scanning. */
    fun onScanned(text: String) {
        if (state.value !is PairingState.Scanning) return
        val code =
            try {
                bridge.read(text, networks.current())
            } catch (error: CoreException) {
                val wrong = if (error.coreCode == ErrorCode.UNSUPPORTED) WrongCode.NEWER else WrongCode.NOT_A_CODE
                state.value = PairingState.Scanning(wrong)
                return
            }
        // Each flow takes its own kind of code; the other kind says what it is.
        val wanted = if (giving) CodeKind.JOIN else CodeKind.ADD
        if (code.kind != wanted) {
            state.value = PairingState.Scanning(if (giving) WrongCode.ADD_CODE else WrongCode.JOIN_CODE)
            return
        }
        start(code)
    }

    private fun start(code: CheckedCode) {
        val talk =
            Conversation(
                onStep = { computer, step ->
                    state.value =
                        when (step) {
                            is Step.Authorize -> PairingState.Authorize(computer.orEmpty(), step.wrong)
                            else -> PairingState.Working(computer, step)
                        }
                },
                onAskAdded = { computer, shown -> state.value = PairingState.ConfirmAdded(computer, shown) },
            )
        conversation = talk
        state.value = PairingState.Working(null, Step.Connecting)
        viewModelScope.launch {
            val end =
                withContext(io) {
                    try {
                        if (giving) bridge.give(code, talk) else bridge.pair(code, talk)
                    } catch (error: CoreException) {
                        PairingEnd.Failed(Failure.BROKEN)
                    } catch (error: Exception) {
                        // This phone's device key couldn't be read (Keystore).
                        conversation = null
                        state.value = PairingState.KeyUnreadable(error.message ?: error.toString())
                        return@withContext null
                    } finally {
                        // No fingerprint key outlives the conversation.
                        talk.end()
                    }
                } ?: return@launch
            conversation = null
            when (end) {
                is PairingEnd.Received -> {
                    onReceived()
                    state.value = PairingState.Intro
                }
                is PairingEnd.Added ->
                    state.value = if (giving) PairingState.Given(end.computer, code.key) else PairingState.Added(end.computer)
                is PairingEnd.Failed ->
                    state.value = if (end.reason == Failure.CANCELLED) PairingState.Intro else PairingState.Failed(end.reason)
            }
        }
    }

    /** The user's answer to the code compare. */
    fun codesMatch(match: Boolean) {
        val talk = conversation ?: return
        state.update { if (it is PairingState.Working) it.copy(answered = true) else it }
        talk.say(if (match) Answer.MATCHES else Answer.DIFFERS)
    }

    /** The user's answer to becoming one of their devices, for a phone with the vault already. */
    fun allowAdded(allow: Boolean) {
        val talk = conversation ?: return
        state.value = PairingState.Working(null, Step.Approving)
        talk.allow(allow)
    }

    /**
     * The user's yes to giving the vault: the fingerprint slot's key, which
     * Keystore released after the fingerprint (copied here; the caller wipes
     * its own), for the core to check.
     */
    fun giveWithKey(slotId: String, key: ByteArray) {
        val talk = conversation ?: return
        if (!approving()) return
        talk.authorize(Authorization.DeviceKey(slotId, key.copyOf()))
    }

    /** The user's yes to giving the vault, with the master password, for the core to check. */
    fun giveWithPassword(password: String) {
        val talk = conversation ?: return
        if (!approving()) return
        talk.authorize(Authorization.MasterPassword(password))
    }

    /** From asking for the yes to checking it; false if it wasn't asking (a second tap, say), which counts for nothing. */
    private fun approving(): Boolean {
        var asked = false
        state.update {
            asked = it is PairingState.Authorize
            if (it is PairingState.Authorize) PairingState.Working(it.computer, Step.Approving) else it
        }
        return asked
    }

    /** Stops what is going on and goes back to the first screen. */
    fun cancel() {
        val talk = conversation
        if (talk == null) {
            state.value = PairingState.Intro
            return
        }
        talk.cancel()
        bridge.cancel()
    }

    /** From a failure or "added": back to the first screen. */
    fun done() {
        state.value = PairingState.Intro
    }

    override fun onCleared() {
        conversation?.let {
            it.cancel()
            bridge.cancel()
        }
    }
}

/**
 * The core's questions during a conversation, answered by the user on the
 * main thread: the core's thread waits here, never the main thread.
 */
class Conversation(
    private val onStep: (String?, Step) -> Unit,
    private val onAskAdded: (String, String) -> Unit,
) : ConversationUi {
    private val answers = LinkedBlockingQueue<Answer>()
    private val added = LinkedBlockingQueue<Boolean>()
    private val authorizations = LinkedBlockingQueue<Authorization>()
    private val keys = Any()

    /** The fingerprint's key last handed over, wiped at the next question or at the end. */
    private var handed: ByteArray? = null // guarded by keys

    /** The conversation is over: a yes given now is wiped, never handed over. */
    private var ended = false // guarded by keys

    override fun show(peer: String?, step: Step) = onStep(peer, step)

    override fun answer(waitMs: UInt): Answer = answers.poll(waitMs.toLong(), TimeUnit.MILLISECONDS) ?: Answer.NOT_YET

    override fun allowAdded(computer: String, code: String): Boolean {
        onAskAdded(computer, code)
        return added.take()
    }

    override fun authorization(waitMs: UInt): Authorization {
        synchronized(keys) {
            handed?.fill(0)
            handed = null
        }
        val given = authorizations.poll(waitMs.toLong(), TimeUnit.MILLISECONDS) ?: return Authorization.NotYet
        if (given is Authorization.DeviceKey) {
            synchronized(keys) {
                if (ended) {
                    given.key.fill(0)
                    return Authorization.Cancel
                }
                handed = given.key
            }
        }
        return given
    }

    fun authorize(authorization: Authorization) {
        synchronized(keys) {
            if (ended) {
                wipe(authorization)
                return
            }
            authorizations.offer(authorization)
        }
    }

    /**
     * The conversation ended: wipes the fingerprint key handed over last,
     * which the core never asks after again once it has its yes, and any
     * yes still waiting (a second tap, or one the core no longer asked for).
     */
    fun end() {
        synchronized(keys) {
            ended = true
            handed?.fill(0)
            handed = null
            while (true) wipe(authorizations.poll() ?: break)
        }
    }

    private fun wipe(authorization: Authorization) {
        if (authorization is Authorization.DeviceKey) authorization.key.fill(0)
    }

    fun say(answer: Answer) {
        answers.offer(answer)
    }

    fun allow(allow: Boolean) {
        added.offer(allow)
    }

    fun cancel() {
        answers.offer(Answer.CANCEL)
        added.offer(false)
        authorizations.offer(Authorization.Cancel)
    }
}
