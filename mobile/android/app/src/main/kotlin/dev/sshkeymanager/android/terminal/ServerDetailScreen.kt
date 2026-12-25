package dev.sshkeymanager.android.terminal

import dev.sshkeymanager.android.ui.AppSnackbarHost
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.sshkeymanager.android.R
import dev.sshkeymanager.android.core.ServerLogin
import dev.sshkeymanager.android.core.SshKeyMark
import dev.sshkeymanager.android.core.SshServerKey
import dev.sshkeymanager.android.core.SshServerState
import dev.sshkeymanager.android.logins.Monogram
import dev.sshkeymanager.android.terminal.ServerDetailViewModel.User
import dev.sshkeymanager.android.ui.components.EmptyState
import dev.sshkeymanager.android.ui.components.ErrorText
import dev.sshkeymanager.android.ui.components.FieldRow
import dev.sshkeymanager.android.ui.components.ListSubheading
import dev.sshkeymanager.android.ui.components.LocalUse
import dev.sshkeymanager.android.ui.components.ScreenColumn
import dev.sshkeymanager.android.ui.components.VaultTopBar
import dev.sshkeymanager.android.ui.components.countsAsUse

/**
 * A server the phone carries, as the terminal will use it: the way to it,
 * or why the phone can't connect; its server keys with their fingerprints,
 * as `ssh-keygen -l` prints them; the vault login bound to it. Reached
 * from the Servers screen. Only the server's keys can be changed here:
 * forgotten, when it got new ones.
 */
@Composable
fun ServerDetailScreen(
    viewModel: ServerDetailViewModel,
    alias: String,
    sessions: TerminalSessions,
    prompter: KeyPrompter,
    onBack: () -> Unit,
    onOpenSession: (Long) -> Unit,
    onOpenLogin: (String) -> Unit,
) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    // Collected, so Connect follows sessions opening and closing elsewhere.
    val tabs by sessions.tabs.collectAsStateWithLifecycle()
    // Read again when back from the terminal (a key trusted there) or the app.
    LifecycleEventEffect(Lifecycle.Event.ON_START) { viewModel.load() }
    var confirmForget by rememberSaveable { mutableStateOf(false) }
    val context = LocalContext.current
    val askNotifications = rememberNotificationAsk { TerminalService.update(context, sessions.live.value.map { it.alias }, running = true) }
    Scaffold(
        snackbarHost = { AppSnackbarHost() },
        topBar = { VaultTopBar(title = alias, onBack = onBack) },
        containerColor = MaterialTheme.colorScheme.background,
    ) { padding ->
        ScreenColumn(Modifier.padding(padding), spacing = 4) {
            val server = state.server
            when {
                state.unreadable -> ErrorText(stringResource(R.string.servers_unreadable))
                state.gone -> EmptyState(null, stringResource(R.string.server_gone))
                server != null -> {
                    when (val way = server.state) {
                        is SshServerState.Available -> {
                            Button(
                                onClick = {
                                    askNotifications()
                                    sessions.open(alias)?.let { onOpenSession(it.id) }
                                },
                                enabled = tabs.size < TerminalSessions.MAX_SESSIONS,
                                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).padding(bottom = 8.dp),
                            ) {
                                Text(stringResource(R.string.server_connect))
                            }
                            Connection(alias, way, state)
                            Keys(state.keys)
                            if (state.forgetFailed) ErrorText(stringResource(R.string.server_keys_forget_failed))
                            if (state.canForget) {
                                TextButton(
                                    onClick = { confirmForget = true },
                                    contentPadding = PaddingValues(0.dp),
                                    modifier = Modifier.heightIn(min = 48.dp),
                                ) {
                                    Text(stringResource(R.string.server_keys_forget))
                                }
                            }
                        }
                        is SshServerState.NotAvailable -> {
                            GroupSubheading(stringResource(R.string.server_connection))
                            Notice(notAvailable(way.alias, way.reason))
                        }
                        is SshServerState.BadSettings -> {
                            GroupSubheading(stringResource(R.string.server_connection))
                            Notice(stringResource(R.string.servers_bad_settings, way.alias))
                        }
                    }
                    BoundLogin(state.login, onOpenLogin)
                }
            }
        }
    }
    if (confirmForget) {
        AlertDialog(
            onDismissRequest = { confirmForget = false },
            modifier = Modifier.countsAsUse(LocalUse.current),
            title = { Text(stringResource(R.string.server_keys_forget_title, alias)) },
            text = { Text(stringResource(R.string.server_keys_forget_body)) },
            confirmButton = {
                TextButton(onClick = {
                    confirmForget = false
                    viewModel.forgetKeys()
                }) { Text(stringResource(R.string.server_keys_forget)) }
            },
            dismissButton = {
                TextButton(onClick = { confirmForget = false }) { Text(stringResource(R.string.action_cancel)) }
            },
        )
    }
    QuestionHost(sessions, prompter)
}

@Composable
private fun GroupSubheading(text: String) {
    ListSubheading(text, Modifier.padding(top = 16.dp, bottom = 4.dp))
}

@Composable
private fun Notice(text: String) {
    Text(text, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
}

@Composable
private fun Divider() = HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

/**
 * The host name, port and user of the server, and the jump hosts on the
 * way, each with the user the terminal signs in to it as.
 */
@Composable
private fun Connection(alias: String, way: SshServerState.Available, state: ServerDetailViewModel.State) {
    val target = way.hops.last()
    val user = state.userOf(target)
    GroupSubheading(stringResource(R.string.server_connection))
    FieldRow(label = stringResource(R.string.server_host), value = target.host, onCopy = null)
    Divider()
    FieldRow(label = stringResource(R.string.server_port), value = target.port.toString(), onCopy = null)
    Divider()
    FieldRow(
        label = stringResource(R.string.server_user),
        value = user.name ?: stringResource(R.string.server_user_asked),
        onCopy = null,
        note =
            when (user.source) {
                User.Source.TYPED -> stringResource(R.string.server_user_typed)
                User.Source.VAULT -> stringResource(R.string.server_user_vault)
                User.Source.SETTINGS, User.Source.ASKED -> null
            },
    )
    // In the order the phone goes through them, each with its user.
    val jumps = way.hops.dropLast(1)
    jumps.forEachIndexed { index, hop ->
        val hopUser = state.userOf(hop)
        Divider()
        FieldRow(
            label = if (jumps.size == 1) stringResource(R.string.server_jump) else stringResource(R.string.server_jump_n, index + 1),
            value = "${hop.alias} · ${address(hop.copy(user = hopUser.name))}",
            onCopy = null,
            note =
                when (hopUser.source) {
                    User.Source.SETTINGS -> null
                    User.Source.TYPED -> stringResource(R.string.server_hop_user_typed, alias)
                    User.Source.VAULT -> stringResource(R.string.server_hop_user_vault, alias)
                    User.Source.ASKED -> stringResource(R.string.server_hop_user_asked)
                },
        )
    }
}

/** The server keys `known_hosts` has for it, each with its fingerprint. */
@Composable
private fun Keys(keys: List<SshServerKey>) {
    GroupSubheading(stringResource(R.string.server_keys))
    if (keys.isEmpty()) {
        Notice(stringResource(R.string.server_keys_none))
        return
    }
    // Trusted keys first; a revoked one's label in the error colour, as it stops a connection.
    keys.sortedBy { it.mark.ordinal }.forEachIndexed { index, key ->
        if (index > 0) Divider()
        Column(Modifier.fillMaxWidth().padding(vertical = 10.dp)) {
            val type = keyType(key.keyType)
            Fingerprint(
                label =
                    when (key.mark) {
                        SshKeyMark.TRUSTED -> type
                        SshKeyMark.REVOKED -> stringResource(R.string.server_key_revoked, type)
                        SshKeyMark.CERT_AUTHORITY -> stringResource(R.string.server_key_ca, type)
                    },
                fingerprint = key.fingerprint,
                labelColor = if (key.mark == SshKeyMark.REVOKED) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

/** The vault's login for the server, which opens; or that there is none. */
@Composable
private fun BoundLogin(login: ServerLogin?, onOpen: (String) -> Unit) {
    GroupSubheading(stringResource(R.string.server_login))
    if (login == null) {
        Notice(stringResource(R.string.server_login_none))
        return
    }
    // In line with the rows above, the whole width a button.
    Row(
        modifier =
            Modifier
                .fillMaxWidth()
                .heightIn(min = 64.dp)
                .clip(MaterialTheme.shapes.small)
                .clickable(onClickLabel = stringResource(R.string.server_login_open), role = Role.Button) { onOpen(login.id) }
                .padding(vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Monogram(login.title)
        Column(Modifier.weight(1f)) {
            Text(login.title, style = MaterialTheme.typography.bodyLarge, maxLines = 1, overflow = TextOverflow.Ellipsis)
            if (login.username.isNotEmpty()) {
                Text(
                    login.username,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
    }
}

/** A key type as `ssh-keygen -l` names it: `ED25519`, `ECDSA`, `RSA`. */
fun keyType(type: String): String =
    when {
        type == "ssh-ed25519" -> "ED25519"
        type.startsWith("ecdsa-sha2-") -> "ECDSA"
        type == "ssh-rsa" -> "RSA"
        type.startsWith("sk-ssh-ed25519") -> "ED25519-SK"
        type.startsWith("sk-ecdsa-") -> "ECDSA-SK"
        else -> type
    }
