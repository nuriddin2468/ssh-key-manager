package dev.sshkeymanager.android.envs

import androidx.annotation.StringRes
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import dev.sshkeymanager.android.clipboard.Clipboard
import dev.sshkeymanager.android.core.EnvVariableInfo
import dev.sshkeymanager.android.core.EnvironmentDetail
import dev.sshkeymanager.android.core.ErrorCode
import dev.sshkeymanager.android.ui.Notice
import dev.sshkeymanager.android.ui.coreCode
import dev.sshkeymanager.android.ui.messageFor
import dev.sshkeymanager.android.vault.VaultSession
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/** The one value the user has shown: its variable's name and the value. */
data class ShownValue(val name: String, val value: String) {
    override fun toString() = "ShownValue(name=$name)"
}

data class EnvironmentState(
    val detail: EnvironmentDetail? = null,
    /** The value shown, only while the user has it shown; one at a time. */
    val shown: ShownValue? = null,
    /** The environment is no longer in the vault, or went to the recycle bin. */
    val gone: Boolean = false,
    @param:StringRes val error: Int? = null,
) {
    override fun toString() = "EnvironmentState(environment=${detail?.environment?.id}, shown=$shown, gone=$gone, error=$error)"
}

/**
 * One environment, read only. Its variables come without values; a value is
 * read from the core when the user asks to see it, one at a time (showing
 * another hides it), and dropped when it's hidden, [SHOWN_MILLIS] after it
 * was shown, when the environment changes, when the screen goes and when
 * the vault locks. Copying reads it again and holds it nowhere here; every
 * copy is marked sensitive (kept out of clipboard history), and a secret
 * variable's is cleared after a while, as a password's is, as on computers.
 *
 * Times are on `now`, a clock that keeps counting while the phone sleeps
 * (`SystemClock.elapsedRealtime`); the screen calls [refresh] every second
 * and as it comes back.
 */
class EnvironmentViewModel(
    private val id: String,
    private val session: VaultSession,
    private val clipboard: Clipboard,
    private val now: () -> Long,
) : ViewModel() {
    private val state = MutableStateFlow(EnvironmentState())
    val uiState: StateFlow<EnvironmentState> = state.asStateFlow()

    private val notices = Channel<Notice>(Channel.BUFFERED)
    val notice = notices.receiveAsFlow()

    /** When the value was shown. */
    private var shownAt: Long? = null

    /** Reading a value to show it, and whose; a hide before it arrives cancels it. */
    private var showing: Job? = null
    private var pending: String? = null

    init {
        viewModelScope.launch { session.changes.collect { load() } }
    }

    /** Reads the environment, at first and after every change saved; a changed one may have new values, so the shown one hides. */
    private suspend fun load() {
        try {
            val detail = session.read { environment(id) }
            val before = state.value.detail
            if (before != null && before != detail) hide()
            state.update { it.copy(detail = detail, gone = false, error = null) }
        } catch (failure: CancellationException) {
            throw failure
        } catch (failure: Exception) {
            if (failure.coreCode == ErrorCode.NOT_FOUND) {
                hide()
                state.value = EnvironmentState(gone = true)
            } else {
                state.update { it.copy(error = messageFor(failure)) }
            }
        }
    }

    private fun variable(name: String): EnvVariableInfo? = state.value.detail?.variables?.firstOrNull { it.name == name }

    /** Whether a variable has a value to show or copy. */
    private fun hasValue(variable: EnvVariableInfo) = !variable.empty && !variable.unresolved

    /**
     * Shows the value of `name`, hiding the one shown before, or hides it
     * again. A hide wins over a show still on its way (the core's thread may
     * be busy): the value read for it is dropped.
     */
    fun toggle(name: String) {
        val current = state.value.shown?.name ?: pending
        hide()
        if (current == name) return
        val variable = variable(name)?.takeIf(::hasValue) ?: return
        pending = name
        showing =
            viewModelScope.launch {
                try {
                    val value = session.read { envValue(id, variable.name) }
                    ensureActive()
                    pending = null
                    shownAt = now()
                    state.update { it.copy(shown = ShownValue(name, value)) }
                } catch (failure: CancellationException) {
                    throw failure
                } catch (failure: Exception) {
                    pending = null
                    notices.send(Notice.Text(messageFor(failure)))
                }
            }
    }

    private fun hide() {
        showing?.cancel()
        showing = null
        pending = null
        shownAt = null
        state.update { it.copy(shown = null) }
    }

    /** Copies the value of `name`, marked sensitive; cleared after a while for a secret variable, as on computers. */
    fun copy(name: String) {
        val variable = variable(name)?.takeIf(::hasValue) ?: return
        viewModelScope.launch {
            try {
                val value = session.read { envValue(id, variable.name) }
                notices.send(Notice.Copied(name, clipboard.copy(name, value, clear = variable.secret)))
            } catch (failure: CancellationException) {
                throw failure
            } catch (failure: Exception) {
                notices.send(Notice.Text(messageFor(failure)))
            }
        }
    }

    /** Hides a value shown [SHOWN_MILLIS] ago, on the clock that counts sleep. */
    fun refresh() {
        shownAt?.let { if (now() - it >= SHOWN_MILLIS) hide() }
    }

    /** [refresh] every second while the screen is up. */
    suspend fun follow() {
        while (true) {
            refresh()
            delay(TICK_MILLIS)
        }
    }

    override fun onCleared() {
        hide()
        state.value = EnvironmentState()
    }

    companion object {
        /** A shown value left on screen hides itself after this, as a password does. */
        const val SHOWN_MILLIS = 30_000L

        /** How often the screen is brought up to date. */
        const val TICK_MILLIS = 1_000L
    }
}
