package dev.sshkeymanager.android.unlock

import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.text.input.clearText
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import dev.sshkeymanager.android.R
import dev.sshkeymanager.android.biometric.FingerprintException
import dev.sshkeymanager.android.biometric.PromptException
import dev.sshkeymanager.android.biometric.PromptText
import dev.sshkeymanager.android.biometric.Prompter
import dev.sshkeymanager.android.core.ErrorCode
import dev.sshkeymanager.android.generator.PasswordTools
import dev.sshkeymanager.android.ui.UiText
import dev.sshkeymanager.android.ui.components.newMasterProblem
import dev.sshkeymanager.android.ui.coreCode
import dev.sshkeymanager.android.ui.messageFor
import dev.sshkeymanager.android.vault.VaultSession
import dev.sshkeymanager.android.vault.VaultState
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/** What the lock screen asks for in place of the master password: the recovery key. */
enum class Recovery {
    /** And a new master password. */
    NEW_MASTER,

    /** Alone: the master password typed was right, and stays. */
    SAME_MASTER,
}

data class UnlockState(
    val busy: Boolean = false,
    val error: UiText? = null,
    /** The master password was right, but the vault's files don't go together: its recovery key opens it. */
    val mismatch: Boolean = false,
    /** Set while the screen asks for the recovery key. */
    val recovery: Recovery? = null,
    /** The recovery key typed is what's wrong. */
    val wrongKey: Boolean = false,
)

/**
 * The lock screen: the master password, or the fingerprint when fingerprint
 * unlock may open the vault, or the recovery key. What is typed lives here
 * only until the vault opens, here or in another screen, the app goes unused
 * for a while ([VaultSession.idle]) or the screen goes.
 */
class UnlockViewModel(private val session: VaultSession, private val tools: PasswordTools) : ViewModel() {
    val password = TextFieldState()
    val recoveryKey = TextFieldState()
    val newMaster = TextFieldState()
    val repeat = TextFieldState()
    private val fields = listOf(password, recoveryKey, newMaster, repeat)

    /** The master password that was right when the vault's files didn't go together. */
    private var right: String? = null

    private val state = MutableStateFlow(UnlockState())
    val uiState: StateFlow<UnlockState> = state.asStateFlow()

    init {
        viewModelScope.launch { session.vaultState.collect { if (it is VaultState.Unlocked) startOver() } }
        viewModelScope.launch { session.idle.collect { if (typed() && !state.value.busy) startOver() } }
    }

    /** zxcvbn's score of what is typed, 0 to 4. */
    fun strength(password: CharSequence): Int = if (password.isEmpty()) 0 else tools.strength(password.toString())

    fun unlock() {
        val typed = password.text.toString()
        if (typed.isEmpty() || state.value.busy) return
        right = null
        state.value = UnlockState(busy = true)
        viewModelScope.launch {
            try {
                session.unlock(typed)
                startOver()
            } catch (failure: Exception) {
                val mismatch = failure.coreCode == ErrorCode.KEYS_MISMATCH
                if (mismatch) right = typed
                stayLocked(UnlockState(error = UiText.Res(messageFor(failure)), mismatch = mismatch))
            }
        }
    }

    fun unlockWithFingerprint(prompter: Prompter, text: PromptText) {
        if (state.value.busy) return
        state.value = UnlockState(busy = true)
        viewModelScope.launch {
            try {
                session.unlockWithFingerprint(prompter, text)
                startOver()
            } catch (failure: PromptException) {
                val error =
                    when (failure.reason) {
                        PromptException.Reason.CANCELLED -> null
                        PromptException.Reason.LOCKED_OUT -> UiText.Res(R.string.error_fingerprint_lockout)
                        PromptException.Reason.FAILED -> failure.message?.let(UiText::Plain) ?: UiText.Res(R.string.error_other)
                    }
                stayLocked(UnlockState(error = error))
            } catch (_: FingerprintException) {
                // The lock screen says why, from the session's state.
                stayLocked(UnlockState())
            } catch (failure: Exception) {
                stayLocked(UnlockState(error = UiText.Res(messageFor(failure))))
            }
        }
    }

    /**
     * Asks for the recovery key instead: alone, if the master password still
     * in its field was right, otherwise with a new one. A wrong one isn't
     * kept: with nothing typed, the form waits for the key to be fetched.
     */
    fun useRecoveryKey() {
        if (state.value.busy) return
        val known = right?.contentEquals(password.text) == true
        if (!known) right = null
        password.clearText()
        state.value = UnlockState(recovery = if (known) Recovery.SAME_MASTER else Recovery.NEW_MASTER)
    }

    /** Back to the master password; what was typed goes. */
    fun useMasterPassword() {
        if (!state.value.busy) startOver()
    }

    /** Opens the vault with the recovery key typed, as `recovery` asked for it. */
    fun recover(recovery: Recovery) {
        if (state.value.busy) return
        val known = right.takeIf { recovery == Recovery.SAME_MASTER }
        val problem =
            when {
                recoveryKey.text.isBlank() -> R.string.recover_empty
                known == null -> newMasterProblem(newMaster, repeat)
                else -> null
            }
        if (problem != null) {
            state.value = UnlockState(recovery = recovery, error = UiText.Res(problem))
            return
        }
        val key = recoveryKey.text.toString()
        val master = known ?: newMaster.text.toString()
        state.value = UnlockState(busy = true, recovery = recovery)
        viewModelScope.launch {
            try {
                session.recover(key, master)
                startOver()
            } catch (failure: Exception) {
                val wrong = failure.coreCode == ErrorCode.WRONG_PASSPHRASE
                val text =
                    when {
                        !wrong -> messageFor(failure)
                        session.newerKeyWaits() -> R.string.error_newer_recovery
                        else -> R.string.error_wrong_recovery
                    }
                stayLocked(UnlockState(recovery = recovery, error = UiText.Res(text), wrongKey = wrong))
            }
        }
    }

    /**
     * Says why the vault didn't open, as `next` has it: unless it opened in
     * another screen meanwhile, or turned out to open with the recovery key
     * alone, which that form says itself.
     */
    private fun stayLocked(next: UnlockState) {
        val now = session.vaultState.value
        val saidByForm = next.recovery == null && (now as? VaultState.Locked)?.recoveryOnly == true
        if (now is VaultState.Unlocked || saidByForm) startOver() else state.value = next
    }

    /** Asks for the master password again, with nothing typed. */
    private fun startOver() {
        wipe()
        state.value = UnlockState()
    }

    private fun typed() = right != null || fields.any { it.text.isNotEmpty() }

    private fun wipe() {
        right = null
        fields.forEach { it.clearText() }
    }

    override fun onCleared() = wipe()
}
