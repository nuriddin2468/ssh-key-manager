package dev.sshkeymanager.android.terminal

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import dev.sshkeymanager.android.core.SshServer
import dev.sshkeymanager.android.core.sshServers
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** The servers the phone carries, as the list shows them. */
class ServersViewModel(
    private val hosts: Hosts,
    private val io: CoroutineDispatcher,
    private val servers: (String) -> List<SshServer> = ::sshServers,
) : ViewModel() {
    data class State(
        val loading: Boolean = true,
        val servers: List<SshServer> = emptyList(),
        /** The carried hosts couldn't be read. */
        val unreadable: Boolean = false,
    )

    private val mutableState = MutableStateFlow(State())
    val state: StateFlow<State> = mutableState.asStateFlow()

    init {
        load()
    }

    /**
     * For carried hosts that can't be read (every call and every sync fails
     * on them): starts again with none, the damaged ones moved aside. The
     * next sync with a computer brings them back.
     */
    fun reset() {
        viewModelScope.launch {
            runCatching { withContext(io) { hosts.reset() } }
            load()
        }
    }

    /** Reads the carried host blocks again (after a sync, say). */
    fun load() {
        viewModelScope.launch {
            mutableState.value =
                try {
                    State(loading = false, servers = withContext(io) { servers(hosts.read().config) })
                } catch (error: CancellationException) {
                    throw error
                } catch (_: Exception) {
                    State(loading = false, unreadable = true)
                }
        }
    }
}
