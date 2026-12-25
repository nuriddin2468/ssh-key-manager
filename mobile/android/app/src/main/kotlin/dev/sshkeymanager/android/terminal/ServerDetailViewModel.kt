package dev.sshkeymanager.android.terminal

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import dev.sshkeymanager.android.core.ServerLogin
import dev.sshkeymanager.android.core.SshHop
import dev.sshkeymanager.android.core.SshKeyMark
import dev.sshkeymanager.android.core.SshServer
import dev.sshkeymanager.android.core.SshServerKey
import dev.sshkeymanager.android.core.SshServerState
import dev.sshkeymanager.android.core.sshServerKeys
import dev.sshkeymanager.android.core.sshServers
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * One server the phone carries, as the terminal will use it: the way to it
 * (or why the phone can't connect), the server keys the carried
 * `known_hosts` has for it, the vault login bound to it and whom it signs
 * in as. A sync with a computer changes it; here the user can only forget
 * the server's keys, which a sync never replaces.
 */
class ServerDetailViewModel(
    private val alias: String,
    private val hosts: Hosts,
    private val io: CoroutineDispatcher,
    /** The vault's login for a server, or `null` (none, or the vault is locked). */
    private val login: suspend (alias: String) -> ServerLogin?,
    private val users: UserNames,
    /** The carried hosts changed here: the user's other devices are due a sync. */
    private val onChange: () -> Unit = {},
    private val servers: (config: String) -> List<SshServer> = ::sshServers,
    private val keys: (knownHosts: String, host: String, port: UShort) -> List<SshServerKey> = ::sshServerKeys,
) : ViewModel() {
    data class State(
        val loading: Boolean = true,
        val server: SshServer? = null,
        /** The keys `known_hosts` has for the server itself (not the jump hosts), in file order. */
        val keys: List<SshServerKey> = emptyList(),
        val login: ServerLogin? = null,
        /** The name the user typed for it on this phone: used when its settings name no user. */
        val typedUser: String? = null,
        /** The phone no longer carries a server of that name. */
        val gone: Boolean = false,
        /** The carried hosts couldn't be read. */
        val unreadable: Boolean = false,
        /** The keys the user asked to forget are still there. */
        val forgetFailed: Boolean = false,
    ) {
        /** Whether there are keys to forget: a revoked one and a certificate authority stay. */
        val canForget: Boolean
            get() = keys.any { it.mark == SshKeyMark.TRUSTED }

        /** The machines on the way, jump hosts first; empty when the phone can't connect. */
        val hops: List<SshHop>
            get() = (server?.state as? SshServerState.Available)?.hops.orEmpty()

        /** Whom the terminal signs in to the server itself as; `null` when the phone can't connect. */
        val user: User?
            get() = hops.lastOrNull()?.let(::userOf)

        /**
         * Whom the terminal signs in to `hop` as and where that comes from,
         * as [TerminalSessions] picks it: the hop's own `User`, else one
         * name for every hop without one, the one typed for the server on
         * this phone, else its vault entry's, else asked.
         */
        fun userOf(hop: SshHop): User {
            hop.user?.let { return User(it, User.Source.SETTINGS) }
            typedUser?.let { return User(it, User.Source.TYPED) }
            login?.username?.takeIf { it.isNotBlank() }?.let { return User(it, User.Source.VAULT) }
            return User(null, User.Source.ASKED)
        }
    }

    /** A user name and where it comes from; `name` is `null` when the user is asked for one. */
    data class User(val name: String?, val source: Source) {
        enum class Source { SETTINGS, TYPED, VAULT, ASKED }
    }

    private val mutableState = MutableStateFlow(State())
    val state: StateFlow<State> = mutableState.asStateFlow()

    init {
        load()
    }

    /** Reads the carried hosts and the vault entry again; a sync or a key trusted in the terminal changes them. */
    fun load() {
        viewModelScope.launch {
            val read =
                try {
                    withContext(io) {
                        val carried = hosts.read()
                        val server = servers(carried.config).firstOrNull { it.alias == alias }
                        val target = (server?.state as? SshServerState.Available)?.hops?.lastOrNull()
                        val found = target?.let { keys(carried.knownHosts, it.host, it.port) }.orEmpty()
                        State(loading = false, server = server, keys = found, gone = server == null, typedUser = users.get(alias))
                    }
                } catch (error: CancellationException) {
                    throw error
                } catch (_: Exception) {
                    State(loading = false, unreadable = true)
                }
            mutableState.value = read.copy(login = if (read.server != null) boundLogin() else null)
        }
    }

    /**
     * Forgets the keys trusted for the server, once the user confirmed that
     * it got new ones: the next sync brings a computer's, or the next
     * connection shows the server's to check.
     */
    fun forgetKeys() {
        val target = state.value.hops.lastOrNull() ?: return
        viewModelScope.launch {
            try {
                if (withContext(io) { hosts.forgetServerKeys(target.host, target.port) }) onChange()
                load()
            } catch (error: CancellationException) {
                throw error
            } catch (_: Exception) {
                mutableState.value = state.value.copy(forgetFailed = true)
            }
        }
    }

    /** The vault's login for the server; `null` when it can't be read now (the vault just locked, say). */
    private suspend fun boundLogin(): ServerLogin? =
        try {
            login(alias)
        } catch (error: CancellationException) {
            throw error
        } catch (_: Exception) {
            null
        }
}
