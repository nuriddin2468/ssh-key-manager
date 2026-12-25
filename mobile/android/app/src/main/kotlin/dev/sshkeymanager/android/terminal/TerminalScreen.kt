package dev.sshkeymanager.android.terminal

import dev.sshkeymanager.android.ui.rememberAppSnackbar
import android.graphics.Typeface
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.inputmethod.InputMethodManager
import androidx.annotation.StringRes
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.termux.terminal.TerminalSession
import com.termux.view.TerminalView
import com.termux.view.TerminalViewClient
import dev.sshkeymanager.android.R
import dev.sshkeymanager.android.core.SshException
import dev.sshkeymanager.android.ui.components.LocalUse
import dev.sshkeymanager.android.ui.components.ScreenGutter
import dev.sshkeymanager.android.ui.components.VaultTopBar
import dev.sshkeymanager.android.ui.components.countsAsUse

/**
 * One session's terminal: Termux's view, the session's state above it when
 * it isn't simply open (connecting, ended, lost, failed, with what to do),
 * the extra keys under it, over the keyboard. The top bar switches between
 * sessions and pastes.
 */
@Composable
fun TerminalScreen(
    tab: TerminalTab,
    sessions: TerminalSessions,
    prompter: KeyPrompter,
    onBack: () -> Unit,
    onSwitch: (Long) -> Unit,
    onServers: () -> Unit,
) {
    val state by tab.state.collectAsStateWithLifecycle()
    val title by tab.title.collectAsStateWithLifecycle()
    val modifiers = remember { ModifierKeys() }
    var view by remember { mutableStateOf<TerminalView?>(null) }
    val snackbar = rememberAppSnackbar()
    val keyNotKept = stringResource(R.string.terminal_key_not_kept)
    val notice by tab.notice.collectAsStateWithLifecycle()
    LaunchedEffect(notice) {
        when (notice) {
            null -> Unit
            TerminalTab.Notice.KEY_NOT_KEPT -> {
                snackbar.showSnackbar(keyNotKept)
                // Gone once seen; left for next time if the screen went first.
                tab.noticeShown()
            }
        }
    }
    Scaffold(
        snackbarHost = { SnackbarHost(snackbar) },
        topBar = {
            VaultTopBar(
                title = if (title == tab.alias) tab.alias else "${tab.alias} · $title",
                onBack = onBack,
                actions = {
                    TextButton(onClick = { tab.session.onPasteTextFromClipboard() }, enabled = state == TerminalTab.State.Open) {
                        Text(stringResource(R.string.terminal_paste))
                    }
                    SessionsMenu(tab, sessions, onSwitch, onServers)
                },
            )
        },
        containerColor = TerminalBackground,
    ) { padding ->
        Column(Modifier.fillMaxSize().padding(padding).consumeWindowInsets(padding).imePadding()) {
            StatusBanner(
                state = state,
                tab = tab,
                onReconnect = { sessions.reconnect(tab) },
                onChangeUser = { sessions.changeUser(tab) },
                onClose = {
                    sessions.close(tab)
                    onBack()
                },
            )
            TerminalArea(tab, modifiers, onView = { view = it }, modifier = Modifier.weight(1f).fillMaxWidth())
            ExtraKeysRow(
                modifiers = modifiers,
                onKey = { key ->
                    val target = view ?: return@ExtraKeysRow
                    when (key) {
                        is ExtraKey.Code -> {
                            target.onKeyDown(key.keyCode, KeyEvent(KeyEvent.ACTION_DOWN, key.keyCode))
                            target.onKeyUp(key.keyCode, KeyEvent(KeyEvent.ACTION_UP, key.keyCode))
                        }
                        is ExtraKey.Char -> target.inputCodePoint(key.codePoint, false, false)
                    }
                },
            )
        }
    }
    QuestionHost(sessions, prompter)
}

/** Termux's view of the session; it stays attached while on screen. */
@Composable
private fun TerminalArea(tab: TerminalTab, modifiers: ModifierKeys, onView: (TerminalView?) -> Unit, modifier: Modifier) {
    val use by rememberUpdatedState(LocalUse.current)
    val root = LocalView.current
    var fontSp by rememberSaveable { mutableFloatStateOf(DEFAULT_FONT_SP) }
    // Pixels per sp: the screen's density and the user's font size.
    val density = with(LocalDensity.current) { 1.sp.toPx() }
    val description = stringResource(R.string.terminal_description, tab.alias)
    val client =
        remember(tab) {
            ViewClient(
                modifiers = modifiers,
                onUse = { tab.typed() },
                onFont = { scale ->
                    fontSp = (fontSp * scale).coerceIn(MIN_FONT_SP, MAX_FONT_SP)
                    (fontSp * density).toInt()
                },
            )
        }
    DisposableEffect(tab) {
        // A server may set the clipboard only while its terminal is in front.
        tab.onScreen = { tab.view?.let { it.isShown && it.hasWindowFocus() } == true }
        onDispose {
            tab.onScreen = { false }
            // Leaving the terminal puts its keyboard away too (the terminal's
            // view has left the window by now; the app's root hasn't).
            root.context.getSystemService(InputMethodManager::class.java)?.hideSoftInputFromWindow(root.windowToken, 0)
            tab.view = null
            onView(null)
        }
    }
    AndroidView(
        // A little room from the screen's edges, in the terminal's own black.
        modifier = modifier.background(TerminalBackground).padding(horizontal = 4.dp).countsAsUse(use),
        factory = { viewContext ->
            TerminalView(viewContext, null).apply {
                setTerminalViewClient(client)
                client.view = this
                setTextSize((fontSp * density).toInt())
                setTypeface(Typeface.MONOSPACE)
                isFocusable = true
                isFocusableInTouchMode = true
                contentDescription = description
                attachSession(tab.session)
                tab.view = this
                onView(this)
                requestFocus()
            }
        },
        update = { view ->
            if (view.currentSession !== tab.session) {
                view.attachSession(tab.session)
                tab.view = view
                onView(view)
            }
            view.onScreenUpdated()
        },
    )
}

/** Termux's view asks the app: keys held on the extra row, font size, the keyboard. */
private class ViewClient(
    private val modifiers: ModifierKeys,
    private val onUse: () -> Unit,
    /** The new font size in pixels, for a pinch's scale. */
    private val onFont: (Float) -> Int,
) : TerminalViewClient {
    var view: TerminalView? = null

    override fun onScale(scale: Float): Float {
        if (scale in 0.9f..1.1f) return scale
        view?.setTextSize(onFont(scale))
        return 1f
    }

    override fun onSingleTapUp(e: MotionEvent?) {
        val target = view ?: return
        target.requestFocus()
        target.context.getSystemService(InputMethodManager::class.java)?.showSoftInput(target, 0)
    }

    override fun shouldBackButtonBeMappedToEscape() = false

    // A password-style keyboard: no autocorrect, no suggestions.
    override fun shouldEnforceCharBasedInput() = true

    override fun shouldUseCtrlSpaceWorkaround() = false

    override fun isTerminalViewSelected() = true

    override fun copyModeChanged(copyMode: Boolean) = Unit

    override fun onKeyDown(keyCode: Int, e: KeyEvent?, session: TerminalSession?): Boolean {
        onUse()
        return false
    }

    override fun onKeyUp(keyCode: Int, e: KeyEvent?) = false

    override fun onLongPress(event: MotionEvent?) = false

    override fun readControlKey() = modifiers.takeCtrl()

    override fun readAltKey() = modifiers.takeAlt()

    override fun readShiftKey() = false

    override fun readFnKey() = false

    override fun onCodePoint(codePoint: Int, ctrlDown: Boolean, session: TerminalSession?): Boolean {
        onUse()
        return false
    }

    override fun onEmulatorSet() = Unit

    // What the view would log may hold what was typed: never logged.
    override fun logError(tag: String?, message: String?) = Unit

    override fun logWarn(tag: String?, message: String?) = Unit

    override fun logInfo(tag: String?, message: String?) = Unit

    override fun logDebug(tag: String?, message: String?) = Unit

    override fun logVerbose(tag: String?, message: String?) = Unit

    override fun logStackTraceWithMessage(tag: String?, message: String?, e: Exception?) = Unit

    override fun logStackTrace(tag: String?, e: Exception?) = Unit
}

@Composable
private fun SessionsMenu(tab: TerminalTab, sessions: TerminalSessions, onSwitch: (Long) -> Unit, onServers: () -> Unit) {
    val tabs by sessions.tabs.collectAsStateWithLifecycle()
    val state by tab.state.collectAsStateWithLifecycle()
    var open by remember { mutableStateOf(false) }
    IconButton(onClick = { open = true }) {
        Icon(Icons.Filled.MoreVert, contentDescription = stringResource(R.string.terminal_menu))
    }
    DropdownMenu(expanded = open, onDismissRequest = { open = false }, modifier = Modifier.countsAsUse(LocalUse.current)) {
        tabs.filter { it !== tab }.forEach { other ->
            DropdownMenuItem(
                text = { Text(stringResource(R.string.terminal_switch_to, other.alias)) },
                onClick = {
                    open = false
                    onSwitch(other.id)
                },
            )
        }
        DropdownMenuItem(
            text = { Text(stringResource(R.string.terminal_new_session)) },
            enabled = sessions.canOpen,
            onClick = {
                open = false
                onServers()
            },
        )
        HorizontalDivider()
        if (tab.userChangeable) {
            DropdownMenuItem(
                text = { Text(stringResource(R.string.terminal_change_user)) },
                onClick = {
                    open = false
                    sessions.changeUser(tab)
                },
            )
        }
        DropdownMenuItem(
            text = { Text(stringResource(R.string.terminal_disconnect)) },
            enabled = state == TerminalTab.State.Open || state == TerminalTab.State.Connecting,
            onClick = {
                open = false
                tab.disconnect()
            },
        )
    }
}

/** Above the terminal: what the session is doing when it isn't simply open, and what can be done. */
@Composable
private fun StatusBanner(
    state: TerminalTab.State,
    tab: TerminalTab,
    onReconnect: () -> Unit,
    onChangeUser: () -> Unit,
    onClose: () -> Unit,
) {
    val alias = tab.alias
    when (state) {
        TerminalTab.State.Open -> Unit
        TerminalTab.State.Connecting ->
            Column(Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surfaceContainer)) {
                LinearProgressIndicator(Modifier.fillMaxWidth())
                Text(
                    stringResource(R.string.terminal_connecting, alias),
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.padding(horizontal = ScreenGutter, vertical = 12.dp).semantics { liveRegion = LiveRegionMode.Polite },
                )
            }
        is TerminalTab.State.Failed -> {
            val error = state.error
            if (error is SshException.HostKeyChanged) {
                HostKeyChangedCard(error, onClose)
            } else {
                // A refused sign-in on a server whose user the app chose: another name may be the one.
                val changeUser = if (error is SshException.AuthFailed && tab.userChangeable) onChangeUser else null
                Banner(failure(error, alias, tab.keyInvalidated), stringResource(R.string.terminal_retry), onReconnect, onClose, changeUser)
            }
        }
        is TerminalTab.State.Ended ->
            Banner(ended(state), stringResource(R.string.terminal_reconnect), onReconnect, onClose)
        TerminalTab.State.Lost ->
            Banner(stringResource(R.string.terminal_lost), stringResource(R.string.terminal_reconnect), onReconnect, onClose)
        TerminalTab.State.Cancelled ->
            Banner(stringResource(R.string.terminal_cancelled), stringResource(R.string.terminal_connect), onReconnect, onClose)
        TerminalTab.State.Disconnected ->
            Banner(stringResource(R.string.terminal_disconnected), stringResource(R.string.terminal_reconnect), onReconnect, onClose)
    }
}

@Composable
private fun Banner(
    message: String,
    again: String,
    onAgain: () -> Unit,
    onClose: () -> Unit,
    onChangeUser: (() -> Unit)? = null,
) {
    Column(
        Modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surfaceContainer)
            .padding(start = ScreenGutter, end = 8.dp, top = 12.dp),
    ) {
        Text(message, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite })
        Row(Modifier.align(Alignment.End), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
            TextButton(onClick = onClose, modifier = Modifier.heightIn(min = 48.dp)) { Text(stringResource(R.string.terminal_close)) }
            if (onChangeUser != null) {
                TextButton(onClick = onChangeUser, modifier = Modifier.heightIn(min = 48.dp)) { Text(stringResource(R.string.terminal_change_user_short)) }
            }
            TextButton(onClick = onAgain, modifier = Modifier.heightIn(min = 48.dp)) { Text(again) }
        }
    }
}

/** A server whose key changed: a hard stop, with both keys, and no way around it here: the old keys are forgotten on the server's page. */
@Composable
private fun HostKeyChangedCard(error: SshException.HostKeyChanged, onClose: () -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth().padding(8.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer, contentColor = MaterialTheme.colorScheme.onErrorContainer),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text(
                stringResource(R.string.host_key_changed_title, error.alias),
                style = MaterialTheme.typography.titleMedium,
                modifier = Modifier.semantics { heading() },
            )
            Text(stringResource(R.string.host_key_changed_body), style = MaterialTheme.typography.bodyMedium)
            Fingerprint(stringResource(R.string.host_key_changed_now, error.keyType), error.fingerprint)
            error.knownFingerprints.forEach { known ->
                Fingerprint(stringResource(R.string.host_key_changed_known, error.keyType), known)
            }
            Text(stringResource(R.string.host_key_changed_fix), style = MaterialTheme.typography.bodyMedium)
            TextButton(onClick = onClose, modifier = Modifier.align(Alignment.End).heightIn(min = 48.dp)) {
                Text(stringResource(R.string.terminal_close))
            }
        }
    }
}

@Composable
private fun ended(state: TerminalTab.State.Ended): String =
    when {
        state.exitStatus != null -> stringResource(R.string.terminal_ended_status, state.exitStatus)
        state.signal != null -> stringResource(R.string.terminal_ended_signal, state.signal)
        else -> stringResource(R.string.terminal_ended)
    }

/** What to tell the user when a connection didn't open. The core's `detail` is never shown. */
@Composable
fun failure(error: Throwable, alias: String, keyInvalidated: Boolean = false): String =
    when (error) {
        is SshException.NotAvailable -> notAvailable(error.alias, error.reason)
        is SshException.BadSettings -> stringResource(R.string.servers_bad_settings, error.alias)
        is SshException.NoUser -> stringResource(R.string.error_ssh_no_user, error.alias)
        is SshException.NameNotFound -> stringResource(R.string.error_ssh_name, error.host)
        is SshException.Refused -> stringResource(R.string.error_ssh_refused, "${error.host}:${error.port}")
        is SshException.TimedOut -> stringResource(R.string.error_ssh_timed_out, "${error.host}:${error.port}")
        is SshException.Unreachable -> stringResource(R.string.error_ssh_unreachable, "${error.host}:${error.port}")
        is SshException.JumpFailed -> stringResource(R.string.error_ssh_jump, error.jump, "${error.host}:${error.port}")
        is SshException.HostKeyRevoked -> stringResource(R.string.error_ssh_revoked, error.alias)
        is SshException.UnknownHostDeclined -> stringResource(R.string.error_ssh_declined, error.alias)
        is SshException.Incompatible -> stringResource(R.string.error_ssh_incompatible, error.alias)
        // Keystore dropped the key: putting it on the server wouldn't help.
        is SshException.AuthFailed ->
            if (keyInvalidated) {
                stringResource(R.string.error_ssh_key_invalidated)
            } else {
                stringResource(R.string.error_ssh_auth, "${error.user}@${error.alias}")
            }
        is SshException.Signer -> stringResource(R.string.error_ssh_signer)
        is SshException.App ->
            if (error.detail.startsWith(TerminalSessions.KEY_INVALIDATED) || error.detail.startsWith(TerminalSessions.KEY_GONE)) {
                stringResource(R.string.error_ssh_key_invalidated)
            } else {
                stringResource(R.string.error_ssh_other, alias)
            }
        is SshException.ShellRefused -> stringResource(R.string.error_ssh_shell, error.alias)
        is SshException.Disconnected -> stringResource(R.string.terminal_lost)
        else -> stringResource(R.string.error_ssh_other, alias)
    }

/** A session's state in a word or two, for lists. */
@StringRes
fun stateLabel(state: TerminalTab.State): Int =
    when (state) {
        TerminalTab.State.Connecting -> R.string.session_connecting
        TerminalTab.State.Open -> R.string.session_open
        is TerminalTab.State.Ended -> R.string.session_ended
        TerminalTab.State.Disconnected -> R.string.session_disconnected
        TerminalTab.State.Lost -> R.string.session_lost
        is TerminalTab.State.Failed, TerminalTab.State.Cancelled -> R.string.session_not_connected
    }

/** Termux's own background: the terminal stays dark in either theme, as its colours expect. */
private val TerminalBackground = Color.Black

private const val DEFAULT_FONT_SP = 13f
private const val MIN_FONT_SP = 8f
private const val MAX_FONT_SP = 28f
