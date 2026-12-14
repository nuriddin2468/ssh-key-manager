package dev.sshkeymanager.android.history

import androidx.annotation.StringRes
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import dev.sshkeymanager.android.R
import dev.sshkeymanager.android.core.ErrorCode
import dev.sshkeymanager.android.devices.UserTurn
import dev.sshkeymanager.android.core.SyncHistoryItem
import dev.sshkeymanager.android.core.SyncHistoryRecord
import dev.sshkeymanager.android.core.UndoChoices
import dev.sshkeymanager.android.core.UndoPreview
import dev.sshkeymanager.android.core.UndoResult
import dev.sshkeymanager.android.ui.coreCode
import dev.sshkeymanager.android.ui.messageFor
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** What the user is told when the history refused or failed. */
@StringRes
internal fun historyMessage(error: Throwable): Int =
    when (error.coreCode) {
        ErrorCode.BUSY -> R.string.history_busy
        ErrorCode.ALREADY_EXISTS -> R.string.history_undone_already
        ErrorCode.CONFLICT -> R.string.undo_stale
        else -> messageFor(error)
    }

/** Runs `work` on `io`; a failure (but a cancel) as `null` with what to say. */
private suspend fun <T> attempt(io: CoroutineDispatcher, work: () -> T): Result<T> =
    try {
        Result.success(withContext(io) { work() })
    } catch (error: CancellationException) {
        throw error
    } catch (error: Exception) {
        Result.failure(error)
    }

/** The history's list: loaded when the screen shows, again after an Undo. */
class SyncHistoryViewModel(
    private val bridge: HistoryBridge,
    private val io: CoroutineDispatcher,
) : ViewModel() {
    data class State(
        val loading: Boolean = true,
        val items: List<SyncHistoryItem> = emptyList(),
        @param:StringRes val error: Int? = null,
    )

    private val mutableState = MutableStateFlow(State())
    val state: StateFlow<State> = mutableState.asStateFlow()

    fun load() {
        viewModelScope.launch {
            val listed = attempt(io) { bridge.list() }
            mutableState.value =
                listed.fold(
                    onSuccess = { State(loading = false, items = it) },
                    onFailure = { State(loading = false, error = historyMessage(it)) },
                )
        }
    }
}

/** One record opened. */
class SyncRecordViewModel(
    private val id: String,
    private val bridge: HistoryBridge,
    private val io: CoroutineDispatcher,
) : ViewModel() {
    data class State(
        val loading: Boolean = true,
        val record: SyncHistoryRecord? = null,
        @param:StringRes val error: Int? = null,
    )

    private val mutableState = MutableStateFlow(State())
    val state: StateFlow<State> = mutableState.asStateFlow()

    fun load() {
        viewModelScope.launch {
            val opened = attempt(io) { bridge.record(id) }
            mutableState.value =
                opened.fold(
                    onSuccess = { State(loading = false, record = it) },
                    onFailure = { State(loading = false, error = historyMessage(it)) },
                )
        }
    }
}

/**
 * Undo of one record: its preview first, the user's choices on what changed
 * since, then the Undo and what it did. The preview the core keeps is
 * dropped when the screen goes ([onCleared]), and when the vault locks.
 */
class UndoViewModel(
    private val id: String,
    private val bridge: HistoryBridge,
    private val io: CoroutineDispatcher,
    /** The vault changed: what shows it reads it again. */
    private val onChanged: suspend () -> Unit = {},
    /** The Undo needs the phone's one turn: it waits for an automatic sync in its way. */
    private val turn: UserTurn = UserTurn.NONE,
) : ViewModel() {
    sealed interface State {
        data object Loading : State

        /** `putBack` holds the conflicts put back as before the sync, by id; the rest are kept. */
        data class Preview(
            val preview: UndoPreview,
            val hosts: Set<String> = emptySet(),
            val vault: Set<String> = emptySet(),
            val undoing: Boolean = false,
            @param:StringRes val error: Int? = null,
            /** The error is that the preview is out of date: look again. */
            val stale: Boolean = false,
        ) : State

        /** What the Undo did; `peer` names the sync for the screen's heading. */
        data class Done(val result: UndoResult, val peer: String) : State

        /** The preview couldn't be made; `retry` unless looking again can't help (undone already). */
        data class Failed(@param:StringRes val error: Int, val retry: Boolean = true) : State
    }

    private val mutableState = MutableStateFlow<State>(State.Loading)
    val state: StateFlow<State> = mutableState.asStateFlow()

    init {
        load()
    }

    /** Works the preview out again (after "Look again"). */
    fun load() {
        mutableState.value = State.Loading
        viewModelScope.launch {
            val preview = attempt(io) { bridge.preview(id) }
            mutableState.value =
                preview.fold(
                    onSuccess = { State.Preview(it) },
                    onFailure = { failed(it) },
                )
        }
    }

    /** A host changed since the sync: put back as before it (`true`), or kept as it is now. */
    fun chooseHost(host: String, putBack: Boolean) {
        mutableState.update { state ->
            if (state !is State.Preview || state.undoing) return@update state
            state.copy(hosts = if (putBack) state.hosts + host else state.hosts - host)
        }
    }

    /** The same for one of the vault's items. */
    fun chooseItem(item: String, putBack: Boolean) {
        mutableState.update { state ->
            if (state !is State.Preview || state.undoing) return@update state
            state.copy(vault = if (putBack) state.vault + item else state.vault - item)
        }
    }

    fun undo() {
        val shown = mutableState.value as? State.Preview ?: return
        if (shown.undoing) return
        mutableState.value = shown.copy(undoing = true, error = null, stale = false)
        viewModelScope.launch {
            val choices = UndoChoices(hosts = shown.hosts.toList(), vault = shown.vault.toList())
            // An Undo started finishes in the core either way: what shows the
            // vault reads it again even if this screen went meanwhile.
            val done =
                withContext(NonCancellable) {
                    turn
                        .take(busy = { it.exceptionOrNull()?.coreCode == ErrorCode.BUSY }) { attempt(io) { bridge.undo(id, choices) } }
                        .also { if (it.isSuccess) onChanged() }
                }
            mutableState.value =
                done.fold(
                    onSuccess = { State.Done(it, shown.preview.peerName) },
                    onFailure = { error ->
                        when (error.coreCode) {
                            // Refused before it began: the preview stays, Undo again.
                            ErrorCode.BUSY -> shown.copy(undoing = false, error = historyMessage(error))
                            ErrorCode.ALREADY_EXISTS -> failed(error)
                            // Anything else used the preview up: look again.
                            else -> shown.copy(undoing = false, error = historyMessage(error), stale = true)
                        }
                    },
                )
        }
    }

    private fun failed(error: Throwable): State.Failed =
        State.Failed(historyMessage(error), retry = error.coreCode != ErrorCode.ALREADY_EXISTS)

    override fun onCleared() {
        // Whatever the core opened of the record's copy goes with the screen;
        // the core waits for no vault work to drop it.
        runCatching { bridge.close() }
    }
}
