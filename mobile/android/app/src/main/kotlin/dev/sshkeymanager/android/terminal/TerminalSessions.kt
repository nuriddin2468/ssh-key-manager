package dev.sshkeymanager.android.terminal

import android.content.Context
import androidx.core.content.edit
import dev.sshkeymanager.android.biometric.KeyGoneException
import dev.sshkeymanager.android.biometric.KeyInvalidatedException
import dev.sshkeymanager.android.biometric.PromptException
import dev.sshkeymanager.android.core.SshAuthPrompt
import dev.sshkeymanager.android.core.SshCallbackException
import dev.sshkeymanager.android.core.SshCallbacks
import dev.sshkeymanager.android.core.SshConnectRequest
import dev.sshkeymanager.android.core.SshHop
import dev.sshkeymanager.android.core.SshSignRequest
import dev.sshkeymanager.android.core.SshUnknownHost
import dev.sshkeymanager.android.core.sshRoute
import java.security.GeneralSecurityException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/** The user name a server is signed in to with, when its settings name none; tests stand in for preferences. */
interface UserNames {
    fun get(alias: String): String?

    fun set(alias: String, user: String)

    fun forget(alias: String)
}

/** Remembered on this phone only, per server; never synced. */
class PrefsUserNames(context: Context) : UserNames {
    private val prefs = context.getSharedPreferences("terminal", Context.MODE_PRIVATE)

    override fun get(alias: String): String? = prefs.getString(KEY + alias, null)

    override fun set(alias: String, user: String) {
        prefs.edit { putString(KEY + alias, user) }
    }

    override fun forget(alias: String) {
        prefs.edit { remove(KEY + alias) }
    }

    /** Forgets them all: the phone's servers go. */
    fun forgetAll() {
        prefs.edit(commit = true) { prefs.all.keys.filter { it.startsWith(KEY) }.forEach(::remove) }
    }

    private companion object {
        const val KEY = "user:"
    }
}

/**
 * The open terminal sessions, for the whole process: they outlive the
 * screens (the foreground service keeps the process while one is open)
 * and the vault's lock. Connecting asks the user through [questions].
 *
 * - The carried host blocks and `known_hosts` go with each connection; a
 *   server key the user trusts is added to the carried `known_hosts`, which
 *   the next sync takes to the computers.
 * - The phone's key is made on first use and offered first; every
 *   signature asks for the fingerprint or the screen lock.
 * - A server whose settings name no user is signed in to as the name the
 *   user typed for it before, else its vault login's, else the user is
 *   asked; a typed name is kept once it signed in, and [changeUser] asks
 *   again.
 */
class TerminalSessions(
    private val scope: CoroutineScope,
    private val io: CoroutineDispatcher,
    private val hosts: Hosts,
    private val keys: PhoneKeys,
    private val opener: ShellOpener,
    private val vaultUser: suspend (alias: String) -> String?,
    private val users: UserNames,
    private val clipboard: TerminalClipboard,
    /** The machines on the way to a server, from the carried host blocks (the core's `sshRoute`). */
    private val route: (config: String, alias: String) -> List<SshHop> = ::sshRoute,
    /** The user typed into a session: it counts as using the app. */
    private val onUse: () -> Unit = {},
    /** The user trusted a server key, which the phone keeps: a change for the user's other devices. */
    private val onKeyKept: () -> Unit = {},
) {
    val questions = Questions()

    private val mutableTabs = MutableStateFlow<List<TerminalTab>>(emptyList())

    /** Every session, open or ended, in the order they were opened. */
    val tabs: StateFlow<List<TerminalTab>> = mutableTabs.asStateFlow()

    /** The sessions connected or connecting: while there is one, the foreground service runs. */
    @OptIn(ExperimentalCoroutinesApi::class)
    val live: StateFlow<List<TerminalTab>> =
        mutableTabs
            .flatMapLatest { list ->
                if (list.isEmpty()) {
                    flowOf(emptyList())
                } else {
                    combine(list.map { it.state }) { states ->
                        list.filterIndexed { i, _ -> states[i] == TerminalTab.State.Open || states[i] == TerminalTab.State.Connecting }
                    }
                }
            }.stateIn(scope, SharingStarted.Eagerly, emptyList())

    private var nextId = 1L

    /** Sessions whose next connection asks for the user name again ([changeUser]). */
    private val askUser = mutableSetOf<Long>()

    fun find(id: Long): TerminalTab? = mutableTabs.value.firstOrNull { it.id == id }

    /** Whether one more session may open. */
    val canOpen: Boolean get() = mutableTabs.value.size < MAX_SESSIONS

    /** Opens a new session to `alias` and starts connecting; `null` at [MAX_SESSIONS]. */
    fun open(alias: String): TerminalTab? {
        if (!canOpen) return null
        val tab = TerminalTab(nextId++, alias, scope, io, clipboard)
        tab.onUse = onUse
        mutableTabs.update { it + tab }
        start(tab)
        return tab
    }

    /** Connects an ended or lost session again; its screen stays. */
    fun reconnect(tab: TerminalTab) = start(tab)

    /**
     * Connects again as another user, for a server whose settings name none:
     * the name remembered for it goes, and the user is asked (a typo, or a
     * vault login's name that isn't the one).
     */
    fun changeUser(tab: TerminalTab) {
        users.forget(tab.alias)
        synchronized(askUser) { askUser += tab.id }
        start(tab)
    }

    /** Ends a session and drops it. */
    fun close(tab: TerminalTab) {
        questions.drop(tab.id)
        synchronized(askUser) { askUser -= tab.id }
        tab.close()
        mutableTabs.update { list -> list.filterNot { it === tab } }
    }

    fun closeAll() = mutableTabs.value.forEach(::close)

    /** The phone's network changed: connections that no longer answer are dropped, to be reconnected. */
    fun networkChanged() {
        live.value.forEach { tab -> scope.launch { tab.checkAlive() } }
    }

    private fun start(tab: TerminalTab) {
        questions.drop(tab.id)
        tab.connect { columns, rows ->
            val carried = hosts.read()
            val hops = route(carried.config, tab.alias)
            tab.userChangeable = hops.any { it.user == null }
            val user = if (tab.userChangeable) userFor(tab) else null
            val keyState = keys.create()
            // Each connection anew: after a new key, a refused sign-in no longer says to make one.
            tab.keyInvalidated = keyState == PhoneKeyState.Invalidated
            val key = (keyState as? PhoneKeyState.Ready)?.publicKey
            val request =
                SshConnectRequest(
                    destination = tab.alias,
                    hostsConfig = carried.config,
                    knownHosts = carried.knownHosts,
                    defaultUser = user?.name,
                    publicKey = key,
                    keepaliveSeconds = KEEPALIVE_SECONDS,
                    cols = columns.toUInt(),
                    rows = rows.toUInt(),
                )
            opener.open(request, Callbacks(tab)).also {
                // Signed in: a name the user typed was the right one.
                if (user != null && user.typed) users.set(tab.alias, user.name)
            }
        }
    }

    /** Whom a session signs in as, and whether the user typed it just now. */
    private class User(val name: String, val typed: Boolean)

    /**
     * Whom to sign in as on a server whose settings name no user: the name
     * the user typed for it before (after [changeUser], asked again), else
     * its vault login's, else asked. A typed name is remembered only once it
     * signed in.
     */
    private suspend fun userFor(tab: TerminalTab): User {
        val again = synchronized(askUser) { askUser.remove(tab.id) }
        if (!again) {
            users.get(tab.alias)?.let { return User(it, typed = false) }
            vaultUser(tab.alias)?.takeIf { it.isNotBlank() }?.let { return User(it, typed = false) }
        }
        val question = Question.UserName(tab.id, tab.alias)
        val typed = questions.ask(question, question.answer)?.trim()?.takeIf { it.isNotEmpty() } ?: throw CancellationException("no user name")
        return User(typed, typed = true)
    }

    /** What the SSH client asks of the app, for one session. */
    private inner class Callbacks(private val tab: TerminalTab) : SshCallbacks {
        override suspend fun sign(request: SshSignRequest): ByteArray {
            val signature =
                try {
                    keys.signature()
                } catch (_: KeyInvalidatedException) {
                    throw SshCallbackException.Failed(KEY_INVALIDATED)
                } catch (_: KeyGoneException) {
                    throw SshCallbackException.Failed(KEY_GONE)
                }
            val question = Question.ConfirmKey(tab.id, request.alias, request.user, signature)
            val authorized =
                try {
                    questions.ask(question, question.answer)
                } catch (error: PromptException) {
                    if (error.reason == PromptException.Reason.CANCELLED) throw SshCallbackException.Cancelled()
                    throw SshCallbackException.Failed(error.reason.name)
                }
            return try {
                authorized.update(request.data)
                authorized.sign()
            } catch (error: GeneralSecurityException) {
                throw SshCallbackException.Failed(error.javaClass.simpleName)
            }
        }

        override suspend fun unknownHost(host: SshUnknownHost): Boolean {
            val question = Question.UnknownHost(tab.id, host)
            return questions.ask(question, question.answer)
        }

        override fun hostKeyTrusted(line: String) {
            // On the connection's thread: hand it over and return at once.
            scope.launch(io) {
                // Not kept: the connection goes on, and the user hears that
                // the next one asks again.
                runCatching { hosts.addKnownHost(line) }
                    .onSuccess { added -> if (added) onKeyKept() }
                    .onFailure { tab.notice(TerminalTab.Notice.KEY_NOT_KEPT) }
            }
        }

        override suspend fun answer(prompt: SshAuthPrompt): List<String>? {
            val question = Question.SignIn(tab.id, prompt)
            return questions.ask(question, question.answer)
        }
    }

    companion object {
        /** At most this many sessions at once. */
        const val MAX_SESSIONS = 8

        /** Keepalive for servers whose settings set none, so a dropped network is noticed. */
        val KEEPALIVE_SECONDS: UInt = 30u

        /** What a failed signature says when Keystore dropped the key. */
        const val KEY_INVALIDATED = "phone key invalidated"
        const val KEY_GONE = "phone key gone"
    }
}
