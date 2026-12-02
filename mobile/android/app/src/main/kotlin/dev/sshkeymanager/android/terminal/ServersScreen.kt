package dev.sshkeymanager.android.terminal

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.core.content.edit
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.sshkeymanager.android.R
import dev.sshkeymanager.android.core.SshHop
import dev.sshkeymanager.android.core.SshNotAvailable
import dev.sshkeymanager.android.core.SshServer
import dev.sshkeymanager.android.core.SshServerState
import dev.sshkeymanager.android.logins.Monogram
import dev.sshkeymanager.android.ui.components.ContentMaxWidth
import dev.sshkeymanager.android.ui.components.EmptyState
import dev.sshkeymanager.android.ui.components.ErrorText
import dev.sshkeymanager.android.ui.components.ScreenGutter
import dev.sshkeymanager.android.ui.components.SecondaryButton
import dev.sshkeymanager.android.ui.components.VaultTopBar

/**
 * The servers the phone carries, and the sessions open now. A server the
 * phone can't connect to says why, plainly, and isn't a button. Each
 * server's details (its settings as the phone uses them, its server keys,
 * its vault entry) are a button at the end of its row.
 */
@Composable
fun ServersScreen(
    viewModel: ServersViewModel,
    sessions: TerminalSessions,
    prompter: KeyPrompter,
    onBack: () -> Unit,
    onOpenSession: (Long) -> Unit,
    onPhoneKey: () -> Unit,
    onDetails: (String) -> Unit,
) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    val tabs by sessions.tabs.collectAsStateWithLifecycle()
    val context = LocalContext.current
    // The first session's notification went out before the user's yes: again now.
    val askNotifications = rememberNotificationAsk { TerminalService.update(context, sessions.live.value.map { it.alias }, running = true) }
    Scaffold(
        topBar = {
            VaultTopBar(
                title = stringResource(R.string.servers_title),
                onBack = onBack,
                actions = {
                    IconButton(onClick = onPhoneKey) {
                        Icon(painterResource(R.drawable.ic_key), contentDescription = stringResource(R.string.phone_key_title))
                    }
                },
            )
        },
        containerColor = MaterialTheme.colorScheme.background,
    ) { padding ->
        Box(Modifier.fillMaxSize().padding(padding), contentAlignment = Alignment.TopCenter) {
            LazyColumn(
                modifier = Modifier.widthIn(max = ContentMaxWidth).fillMaxSize(),
                contentPadding = PaddingValues(bottom = 24.dp),
            ) {
                if (tabs.isNotEmpty()) {
                    item(key = "sessions-heading") { SectionHeading(stringResource(R.string.servers_sessions)) }
                    items(tabs, key = { "tab-${it.id}" }) { tab ->
                        SessionRow(tab, onClick = { onOpenSession(tab.id) })
                    }
                    item(key = "servers-heading") { SectionHeading(stringResource(R.string.servers_all)) }
                }
                when {
                    state.unreadable ->
                        item(key = "unreadable") {
                            Column(
                                Modifier.padding(horizontal = ScreenGutter, vertical = 16.dp),
                                verticalArrangement = Arrangement.spacedBy(12.dp),
                            ) {
                                ErrorText(stringResource(R.string.servers_unreadable))
                                Text(
                                    stringResource(R.string.servers_reset_body),
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                SecondaryButton(stringResource(R.string.servers_reset), onClick = viewModel::reset)
                                SecondaryButton(stringResource(R.string.action_retry), onClick = viewModel::load)
                            }
                        }
                    !state.loading && state.servers.isEmpty() ->
                        item(key = "empty") {
                            EmptyState(stringResource(R.string.servers_empty_title), stringResource(R.string.servers_empty_body))
                        }
                }
                items(state.servers, key = { "server-${it.alias}" }) { server ->
                    ServerRow(
                        server = server,
                        enabled = sessions.canOpen,
                        onClick = {
                            askNotifications()
                            sessions.open(server.alias)?.let { onOpenSession(it.id) }
                        },
                        onDetails = { onDetails(server.alias) },
                    )
                    HorizontalDivider(Modifier.padding(start = 72.dp), color = MaterialTheme.colorScheme.outlineVariant)
                }
            }
        }
    }
    QuestionHost(sessions, prompter)
}

@Composable
private fun SectionHeading(text: String) {
    Text(
        text = text,
        style = MaterialTheme.typography.titleSmall,
        color = MaterialTheme.colorScheme.primary,
        modifier = Modifier.padding(start = ScreenGutter, end = ScreenGutter, top = 16.dp, bottom = 4.dp).semantics { heading() },
    )
}

@Composable
private fun SessionRow(tab: TerminalTab, onClick: () -> Unit) {
    val state by tab.state.collectAsStateWithLifecycle()
    val title by tab.title.collectAsStateWithLifecycle()
    ListItem(
        onClick = onClick,
        modifier = Modifier.padding(horizontal = 4.dp),
        leadingContent = { Monogram(tab.alias) },
        supportingContent = { Text(stringResource(stateLabel(state)), maxLines = 1) },
        colors = ListItemDefaults.colors(containerColor = MaterialTheme.colorScheme.background),
    ) {
        Text(if (title == tab.alias) tab.alias else "${tab.alias} · $title", maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

@Composable
private fun ServerRow(server: SshServer, enabled: Boolean, onClick: () -> Unit, onDetails: () -> Unit) {
    val available = server.state is SshServerState.Available
    ListItem(
        onClick = onClick,
        enabled = enabled && available,
        modifier = Modifier.padding(horizontal = 4.dp),
        leadingContent = { Monogram(server.alias) },
        supportingContent = {
            Text(
                serverDetail(server),
                // Read as well as an enabled row: it says why.
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 3,
                overflow = TextOverflow.Ellipsis,
            )
        },
        // Enabled for every server: one the phone can't connect to shows why there too.
        trailingContent = {
            IconButton(onClick = onDetails) {
                Icon(
                    Icons.Outlined.Info,
                    contentDescription = stringResource(R.string.server_details, server.alias),
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        },
        colors =
            ListItemDefaults.colors(
                containerColor = MaterialTheme.colorScheme.background,
                disabledHeadlineColor = MaterialTheme.colorScheme.onSurfaceVariant,
                disabledLeadingIconColor = MaterialTheme.colorScheme.onSurfaceVariant,
            ),
    ) {
        Text(server.alias, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

/** The way to a server, or why the phone can't connect to it. */
@Composable
fun serverDetail(server: SshServer): String =
    when (val state = server.state) {
        is SshServerState.Available -> {
            val target = state.hops.last()
            val jumps = state.hops.dropLast(1).joinToString(", ") { it.alias }
            if (jumps.isEmpty()) {
                address(target)
            } else {
                stringResource(R.string.servers_via, address(target), jumps)
            }
        }
        is SshServerState.NotAvailable -> notAvailable(state.alias, state.reason)
        is SshServerState.BadSettings -> stringResource(R.string.servers_bad_settings, state.alias)
    }

/** `deploy@web.example.com`, with `:port` when it isn't 22. */
fun address(hop: SshHop): String {
    val host = if (hop.port.toInt() == 22) hop.host else "${hop.host}:${hop.port}"
    return hop.user?.let { "$it@$host" } ?: host
}

/** Why a server is not available on the phone, as the server list and the terminal say it. */
@Composable
fun notAvailable(alias: String, reason: SshNotAvailable): String =
    when (reason) {
        is SshNotAvailable.RunsProgram -> stringResource(R.string.servers_na_program, alias, reason.directive)
        is SshNotAvailable.Undecided -> stringResource(R.string.servers_na_undecided, alias)
        is SshNotAvailable.OddLine -> stringResource(R.string.servers_na_odd_line)
    }

/**
 * Asks once, on Android 13 and newer, to show notifications: the one that
 * says sessions are open and can disconnect them. Sessions work without it.
 */
@Composable
fun rememberNotificationAsk(onGranted: () -> Unit): () -> Unit {
    val context = LocalContext.current
    val launcher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted -> if (granted) onGranted() }
    return ask@{
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return@ask
        val granted = ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
        val prefs = context.getSharedPreferences("terminal", Context.MODE_PRIVATE)
        if (granted || prefs.getBoolean(ASKED, false)) return@ask
        prefs.edit { putBoolean(ASKED, true) }
        launcher.launch(Manifest.permission.POST_NOTIFICATIONS)
    }
}

private const val ASKED = "notifications-asked"
