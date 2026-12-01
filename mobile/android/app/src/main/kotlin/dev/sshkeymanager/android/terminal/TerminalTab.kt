package dev.sshkeymanager.android.terminal

import com.termux.terminal.TerminalEmulator
import com.termux.terminal.TerminalSession
import com.termux.terminal.TerminalSessionClient
import com.termux.view.TerminalView
import dev.sshkeymanager.android.core.SshShellEvent
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/** Copying from and pasting into a terminal; tests stand in for the system's clipboard. */
interface TerminalClipboard {
    fun copy(text: String)

    fun text(): String?
}

/**
 * One terminal session: Termux's emulator on one side, an SSH shell on the
 * other. Everything about the emulator happens on the main thread (the
 * view reads it there); the shell is read and written on `io`.
 *
 * - **Reading**: one coroutine asks the shell for its next event for as
 *   long as it is open, on screen or not, and hands output to the emulator
 *   before asking again. The core's channel to it is the only buffer, and
 *   while nobody reads, the whole connection waits, keepalives included.
 * - **Writing**: what is typed, pasted and every new size go through one
 *   queue to one writer, which awaits each until it went out. A slow
 *   connection holds typing back instead of piling it up, and the order
 *   holds. Typed bytes are wiped here once sent.
 * - A new connection ([connect]) keeps the screen and its scrollback.
 */
class TerminalTab(
    val id: Long,
    val alias: String,
    private val scope: CoroutineScope,
    private val io: CoroutineDispatcher,
    private val clipboard: TerminalClipboard,
) : TerminalSession.Transport {
    sealed interface State {
        data object Connecting : State

        data object Open : State

        /** The server ended the shell. */
        data class Ended(val exitStatus: Int?, val signal: String?) : State

        /** The connection went away: the network dropped or changed. */
        data object Lost : State

        /** It didn't connect: why, as the core said. */
        data class Failed(val error: Throwable) : State

        /** The user stopped it while it connected. */
        data object Cancelled : State

        /** The user disconnected it. */
        data object Disconnected : State
    }

    private val mutableState = MutableStateFlow<State>(State.Connecting)
    val state: StateFlow<State> = mutableState.asStateFlow()

    private val mutableTitle = MutableStateFlow(alias)

    /** What the server set as the terminal's title, else the server's name. */
    val title: StateFlow<String> = mutableTitle.asStateFlow()

    /** The view showing this session now, if any; set by the terminal screen. */
    var view: TerminalView? = null

    /**
     * Whether the session is on screen with the app in front: only then may
     * the server set the clipboard (OSC 52). The terminal screen sets it.
     */
    var onScreen: () -> Boolean = { false }

    /** Something the user should hear about a session that isn't its state. */
    enum class Notice {
        /** A server key the user trusted couldn't be kept: the next connection asks again. */
        KEY_NOT_KEPT,
    }

    private val mutableNotice = MutableStateFlow<Notice?>(null)

    /** A notice waiting to be shown: kept while no screen shows the session (Servers, the background). */
    val notice: StateFlow<Notice?> = mutableNotice.asStateFlow()

    fun notice(notice: Notice) {
        mutableNotice.value = notice
    }

    /** The terminal showed the notice. */
    fun noticeShown() {
        mutableNotice.value = null
    }

    /** What counts as using the app (for the vault's lock): set by the sessions. */
    var onUse: () -> Unit = {}

    /**
     * The user typed into the terminal (its view calls this, for keys and
     * the keyboard's text). The only way into [onUse]: what the server
     * sends, and the emulator's answers to it, never count.
     */
    fun typed() = onUse()

    /** Keystore dropped the phone's key: a refused sign-in says so, not "put the key on the server". */
    @Volatile var keyInvalidated = false

    /** The server's settings name no user: the user name can be changed. */
    @Volatile var userChangeable = false

    val session: TerminalSession =
        TerminalSession(this, TerminalEmulator.DEFAULT_TERMINAL_TRANSCRIPT_ROWS, Client()).apply {
            initializeEmulator(INITIAL_COLUMNS, INITIAL_ROWS, 1, 1)
        }

    /** The terminal's size in characters, as the view last measured it. */
    var columns = INITIAL_COLUMNS
        private set
    var rows = INITIAL_ROWS
        private set

    private sealed interface Input {
        class Data(val bytes: ByteArray) : Input

        class Size(val columns: Int, val rows: Int) : Input
    }

    private val input = Channel<Input>(Channel.UNLIMITED)

    @Volatile private var shell: Shell? = null
    private var connection: Job? = null

    /** Counts connections, so only the newest one changes the shell and the state. */
    private var generation = 0

    /** A shell was open once: the screen may hold what it left. */
    private var connected = false

    /** Set when this side decided the connection is gone (the network changed and it didn't answer). */
    @Volatile private var lost = false

    /** Set when the user disconnected: the core reports that shell as lost too. */
    @Volatile private var disconnected = false

    init {
        scope.launch(io) {
            for (item in input) send(item)
        }
    }

    /**
     * What the emulator sends: what the user typed or pasted, and its own
     * answers to the server's queries (the cursor's place, the terminal's
     * kind). It doesn't count as using the app: the terminal's view counts
     * keys and touches, and a server asking every few seconds must not keep
     * the vault open.
     */
    override fun write(data: ByteArray) {
        if (!input.trySend(Input.Data(data)).isSuccess) data.fill(0)
    }

    override fun resize(columns: Int, rows: Int) {
        this.columns = columns
        this.rows = rows
        input.trySend(Input.Size(columns, rows))
    }

    /**
     * Connects with `open`, given the terminal's size, and reads until the
     * shell ends. A connection still running is dropped first.
     */
    fun connect(open: suspend (columns: Int, rows: Int) -> Shell) {
        connection?.cancel()
        // A connection still unwinding never touches the newer one's shell or state.
        val mine = ++generation
        fun current() = generation == mine
        if (connected) {
            // The last shell may have left the screen in a full-screen
            // program's state (vim, tmux with the mouse): back to the
            // normal screen and modes, scrollback kept, so the new shell
            // doesn't get mouse reports typed into it.
            session.append(SANE, SANE.size)
        }
        connection =
            scope.launch {
                lost = false
                disconnected = false
                mutableState.value = State.Connecting
                // Kept as soon as the core returns it, so a cancellation on
                // the way back still closes it.
                var made: Shell? = null
                val opened =
                    try {
                        withContext(io) { made = open(columns, rows) }
                        checkNotNull(made)
                    } catch (error: CancellationException) {
                        if (current()) {
                            mutableState.value = State.Cancelled
                            session.finish()
                        }
                        // Last: coming back from another dispatcher to a
                        // cancelled coroutine throws again.
                        made?.let { abandoned -> withContext(NonCancellable + io) { closeQuietly(abandoned) } }
                        throw error
                    } catch (error: Exception) {
                        if (current()) {
                            mutableState.value = State.Failed(error)
                            session.finish()
                        }
                        return@launch
                    }
                shell = opened
                connected = true
                session.restart()
                mutableState.value = State.Open
                // The view may have measured the terminal while it connected.
                input.trySend(Input.Size(columns, rows))
                try {
                    val closed = read(opened)
                    if (current()) {
                        mutableState.value =
                            if (disconnected) {
                                State.Disconnected
                            } else if (lost || closed.connectionLost) {
                                State.Lost
                            } else {
                                State.Ended(closed.exitStatus?.toInt(), closed.exitSignal)
                            }
                    }
                } finally {
                    if (current()) {
                        shell = null
                        session.finish()
                    }
                    withContext(NonCancellable + io) { closeQuietly(opened) }
                }
            }
    }

    /** Ends the shell and the connection; the screen stays. */
    fun disconnect() {
        val open = shell
        if (open == null) {
            // Still connecting: that stops it.
            connection?.cancel()
            return
        }
        disconnected = true
        scope.launch(io) { runCatching { open.disconnect() } }
    }

    /** Drops the connection and everything waiting to go out: the session is closed for good. */
    fun close() {
        connection?.cancel()
        input.close()
        view = null
    }

    /**
     * After the network changed: asks every machine on the way for an
     * answer, and drops the connection if none comes in time, so the user
     * can connect again at once instead of waiting for keepalives.
     */
    suspend fun checkAlive() {
        val open = shell ?: return
        val answered =
            withTimeoutOrNull(KEEPALIVE_WAIT_MS) {
                runCatching { withContext(io) { open.keepalive() } }.isSuccess
            } == true
        if (!answered && shell === open) {
            lost = true
            withContext(io) { runCatching { open.disconnect() } }
        }
    }

    private suspend fun closeQuietly(shell: Shell) {
        runCatching { shell.disconnect() }
        shell.close()
    }

    private suspend fun read(shell: Shell): SshShellEvent.Closed {
        while (true) {
            when (val event = withContext(io) { shell.nextEvent() }) {
                is SshShellEvent.Output -> session.append(event.data, event.data.size)
                is SshShellEvent.Closed -> return event
            }
        }
    }

    private suspend fun send(item: Input) {
        val open = shell
        try {
            if (open != null) {
                when (item) {
                    is Input.Data -> open.write(item.bytes)
                    is Input.Size -> open.resize(item.columns, item.rows)
                }
            }
        } catch (error: CancellationException) {
            throw error
        } catch (_: Exception) {
            // The shell has gone; the reader hears of it and says so.
        } finally {
            if (item is Input.Data) item.bytes.fill(0)
        }
    }

    /** The emulator's side: the screen changed, a title, the clipboard. */
    private inner class Client : TerminalSessionClient {
        override fun onTextChanged(changedSession: TerminalSession) {
            view?.onScreenUpdated()
        }

        override fun onTitleChanged(changedSession: TerminalSession) {
            mutableTitle.value = changedSession.title?.takeIf { it.isNotBlank() } ?: alias
        }

        override fun onSessionFinished(finishedSession: TerminalSession) = Unit

        override fun onCopyTextToClipboard(session: TerminalSession, text: String) = clipboard.copy(text)

        // A server may set the clipboard only while the user looks at it.
        override fun onServerCopyTextToClipboard(session: TerminalSession, text: String) {
            if (onScreen()) clipboard.copy(text)
        }

        override fun onPasteTextFromClipboard(session: TerminalSession) {
            clipboard.text()?.let { session.emulator?.paste(it) }
        }

        override fun onBell(session: TerminalSession) = Unit

        override fun onColorsChanged(session: TerminalSession) {
            view?.invalidate()
        }

        override fun onTerminalCursorStateChange(state: Boolean) = Unit

        override fun getTerminalCursorStyle(): Int = TerminalEmulator.DEFAULT_TERMINAL_CURSOR_STYLE

        // What the emulator would log may hold what the server sent: never logged.
        override fun logError(tag: String?, message: String?) = Unit

        override fun logWarn(tag: String?, message: String?) = Unit

        override fun logInfo(tag: String?, message: String?) = Unit

        override fun logDebug(tag: String?, message: String?) = Unit

        override fun logVerbose(tag: String?, message: String?) = Unit

        override fun logStackTraceWithMessage(tag: String?, message: String?, e: Exception?) = Unit

        override fun logStackTrace(tag: String?, e: Exception?) = Unit
    }

    companion object {
        /** The size a shell opens with before the view measured it. */
        const val INITIAL_COLUMNS = 80
        const val INITIAL_ROWS = 24

        /** How long a check after a network change waits for an answer. */
        const val KEEPALIVE_WAIT_MS = 10_000L

        /** Leaves the alternate screen, then a soft reset (DECSTR): the normal screen and modes. */
        private val SANE = "\u001b[?1049l\u001b[!p".toByteArray()
    }
}
