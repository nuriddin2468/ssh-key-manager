package dev.sshkeymanager.android.setup

import android.content.res.Resources
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.sshkeymanager.android.R
import dev.sshkeymanager.android.core.ReceivedVault
import dev.sshkeymanager.android.ui.components.AppTile
import dev.sshkeymanager.android.ui.components.ErrorText
import dev.sshkeymanager.android.ui.components.Heading
import dev.sshkeymanager.android.ui.components.ScreenColumn
import dev.sshkeymanager.android.ui.components.SecondaryButton
import dev.sshkeymanager.android.ui.components.SecretField
import dev.sshkeymanager.android.ui.components.StrengthMeter
import dev.sshkeymanager.android.ui.components.strengthLabel
import dev.sshkeymanager.android.ui.toCount

/** The debug build's way to a vault without a computer, on the first screen. */
@Composable
fun DebugCard(onLoad: () -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text(
                text = stringResource(R.string.novault_debug_title),
                style = MaterialTheme.typography.titleMedium,
                modifier = Modifier.semantics { heading() },
            )
            Text(
                text = stringResource(R.string.novault_debug_body),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            SecondaryButton(stringResource(R.string.novault_debug_action), onClick = onLoad)
        }
    }
}

/**
 * What came from the computer, before this phone keeps it: the computer's
 * name and how many logins and servers the vault holds, to set a master
 * password for it, or to throw it away ("This isn't my vault"), which a code
 * someone else showed could have sent.
 */
@Composable
fun ReceivedScreen(received: ReceivedVault?, onKeep: () -> Unit, onDiscard: () -> Unit) {
    var asking by remember { mutableStateOf(false) }
    Scaffold(containerColor = MaterialTheme.colorScheme.background) { padding ->
        ScreenColumn(Modifier.padding(padding), spacing = 20) {
            AppTile()
            val from = received?.from
            Heading(
                if (from != null) stringResource(R.string.received_title, from) else stringResource(R.string.received_title_test),
                stringResource(R.string.received_body),
            )
            if (received != null) {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    shape = MaterialTheme.shapes.large,
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                ) {
                    Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(
                            receivedSummary(LocalResources.current, received.logins.toCount(), received.servers.toCount()),
                            style = MaterialTheme.typography.titleMedium,
                        )
                    }
                }
            }
            Button(onClick = onKeep, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                Text(stringResource(R.string.received_keep))
            }
            SecondaryButton(stringResource(R.string.received_not_mine), onClick = { asking = true }, color = MaterialTheme.colorScheme.error)
        }
    }
    if (asking) {
        AlertDialog(
            onDismissRequest = { asking = false },
            title = { Text(stringResource(R.string.received_discard_title)) },
            text = { Text(stringResource(R.string.received_discard_body)) },
            confirmButton = {
                TextButton(onClick = {
                    asking = false
                    onDiscard()
                }) { Text(stringResource(R.string.received_discard), color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = { TextButton(onClick = { asking = false }) { Text(stringResource(R.string.received_keep_it)) } },
        )
    }
}

/** Setting this phone's master password for the vault it received. */
@Composable
fun SetupScreen(viewModel: SetupViewModel) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    Scaffold(containerColor = MaterialTheme.colorScheme.background) { padding ->
        ScreenColumn(Modifier.padding(padding), spacing = 20) {
            AppTile()
            Heading(stringResource(R.string.setup_title), stringResource(R.string.setup_body))
            SecretField(
                state = viewModel.master,
                label = stringResource(R.string.field_master),
                enabled = !state.busy,
                imeAction = ImeAction.Next,
            )
            val text = viewModel.master.text
            val score = remember(text) { viewModel.strength(text) }
            if (text.isNotEmpty()) {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    StrengthMeter(score)
                    Text(
                        text =
                            if (score < 3) {
                                stringResource(R.string.setup_weak)
                            } else {
                                stringResource(R.string.generator_strength, stringResource(strengthLabel(score)))
                            },
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            SecretField(
                state = viewModel.repeat,
                label = stringResource(R.string.field_master_repeat),
                enabled = !state.busy,
                onImeAction = { viewModel.submit() },
            )
            state.error?.let { ErrorText(stringResource(it)) }
            Button(
                onClick = viewModel::submit,
                enabled = !state.busy,
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
            ) {
                if (state.busy) {
                    CircularProgressIndicator(Modifier.padding(4.dp).heightIn(max = 20.dp), strokeWidth = 2.dp)
                } else {
                    Text(stringResource(R.string.setup_action))
                }
            }
        }
    }
}

/**
 * What came, in one line: "12 logins and 3 server passwords", or the logins
 * alone when no server's password came.
 */
internal fun receivedSummary(resources: Resources, logins: Int, servers: Int): String {
    val loginsText = resources.getQuantityString(R.plurals.received_logins, logins, logins)
    if (servers == 0) return loginsText
    val serversText = resources.getQuantityString(R.plurals.received_servers, servers, servers)
    return resources.getString(R.string.received_both, loginsText, serversText)
}
