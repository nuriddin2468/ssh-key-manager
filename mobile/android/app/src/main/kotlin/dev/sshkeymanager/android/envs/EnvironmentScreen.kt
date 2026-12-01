package dev.sshkeymanager.android.envs

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.sshkeymanager.android.R
import dev.sshkeymanager.android.core.EnvVariableInfo
import dev.sshkeymanager.android.core.EnvironmentDetail
import dev.sshkeymanager.android.ui.NoticeEffect
import dev.sshkeymanager.android.ui.components.CopyButton
import dev.sshkeymanager.android.ui.components.EmptyState
import dev.sshkeymanager.android.ui.components.ErrorText
import dev.sshkeymanager.android.ui.components.FieldRow
import dev.sshkeymanager.android.ui.components.ScreenColumn
import dev.sshkeymanager.android.ui.components.VaultTopBar
import dev.sshkeymanager.android.ui.theme.SecretTextStyle

/**
 * One environment, read only: where it is, its notes and its variables.
 * Values stay hidden until the user shows one (one at a time); each can be
 * copied.
 */
@Composable
fun EnvironmentScreen(viewModel: EnvironmentViewModel, onBack: () -> Unit) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val snackbar = remember { SnackbarHostState() }
    NoticeEffect(viewModel.notice, snackbar)
    // A shown value hides after a while, also when the phone slept.
    LaunchedEffect(viewModel) { viewModel.follow() }
    LifecycleEventEffect(Lifecycle.Event.ON_START) { viewModel.refresh() }
    val detail = state.detail
    Scaffold(
        topBar = { VaultTopBar(title = detail?.environment?.name.orEmpty(), onBack = onBack) },
        snackbarHost = { SnackbarHost(snackbar) },
        containerColor = MaterialTheme.colorScheme.background,
    ) { padding ->
        ScreenColumn(Modifier.padding(padding), spacing = 4) {
            when {
                state.gone -> EmptyState(null, stringResource(R.string.envs_gone))
                detail != null -> Content(detail, state.shown, viewModel)
            }
            state.error?.let { ErrorText(stringResource(it)) }
        }
    }
}

@Composable
private fun Content(detail: EnvironmentDetail, shown: ShownValue?, viewModel: EnvironmentViewModel) {
    val environment = detail.environment
    // Personal is said; a project's name is in the place already.
    val place =
        if (detail.project == null) {
            listOf(stringResource(R.string.envs_personal), environment.place).filter { it.isNotEmpty() }.joinToString(" · ")
        } else {
            environment.place
        }
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        ProjectDot(detail.project)
        Text(place, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
    if (detail.notes.isNotBlank()) {
        FieldRow(label = stringResource(R.string.field_notes), value = detail.notes.trim(), onCopy = null, modifier = Modifier.padding(top = 8.dp))
    }
    Text(
        text = stringResource(R.string.envs_variables_heading),
        style = MaterialTheme.typography.titleSmall,
        color = MaterialTheme.colorScheme.primary,
        modifier = Modifier.padding(top = 16.dp, bottom = 4.dp).semantics { heading() },
    )
    if (detail.variables.isEmpty()) {
        Text(stringResource(R.string.envs_no_variables), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
    detail.variables.forEachIndexed { index, variable ->
        if (index > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
        VariableRow(
            variable = variable,
            shown = shown?.takeIf { it.name == variable.name }?.value,
            onToggle = { viewModel.toggle(variable.name) },
            onCopy = { viewModel.copy(variable.name) },
        )
    }
    Text(
        text = stringResource(R.string.envs_read_only),
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier.padding(top = 20.dp),
    )
}

/**
 * A variable: its name in monospace with what it is (secret, shared, no
 * value), its value hidden until shown, its note; show and copy buttons
 * when it has a value.
 */
@Composable
private fun VariableRow(variable: EnvVariableInfo, shown: String?, onToggle: () -> Unit, onCopy: () -> Unit) {
    val hasValue = !variable.empty && !variable.unresolved
    Row(
        modifier = Modifier.fillMaxWidth().heightIn(min = 64.dp).padding(vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(
            modifier = Modifier.weight(1f).semantics(mergeDescendants = true) {},
            verticalArrangement = Arrangement.spacedBy(2.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                    text = variable.name,
                    style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.weight(1f, fill = false),
                )
                Badges(variable)
            }
            Value(variable, shown)
            if (variable.note.isNotBlank()) {
                Text(variable.note.trim(), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        if (hasValue) {
            IconButton(onClick = onToggle) {
                Icon(
                    painter = painterResource(if (shown != null) R.drawable.ic_visibility_off else R.drawable.ic_visibility),
                    contentDescription = stringResource(if (shown != null) R.string.action_hide else R.string.action_show, variable.name),
                )
            }
            CopyButton(label = variable.name, onCopy = onCopy)
        }
    }
}

@Composable
private fun Badges(variable: EnvVariableInfo) {
    if (variable.secret) {
        Icon(
            Icons.Filled.Lock,
            contentDescription = stringResource(R.string.envs_secret),
            tint = MaterialTheme.colorScheme.primary,
            modifier = Modifier.size(16.dp),
        )
    }
    variable.sharedBy?.let { users ->
        Icon(
            painterResource(R.drawable.ic_link),
            contentDescription = pluralStringResource(R.plurals.envs_shared, users.toInt(), users.toInt()),
            tint = MaterialTheme.colorScheme.secondary,
            modifier = Modifier.size(16.dp),
        )
    }
}

@Composable
private fun Value(variable: EnvVariableInfo, shown: String?) {
    val muted = MaterialTheme.colorScheme.onSurfaceVariant
    when {
        variable.unresolved ->
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Icon(Icons.Filled.Warning, contentDescription = null, tint = MaterialTheme.colorScheme.error, modifier = Modifier.size(16.dp).padding(top = 2.dp))
                Text(stringResource(R.string.envs_unresolved), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
            }
        variable.empty -> Text(stringResource(R.string.envs_empty_value), style = MaterialTheme.typography.bodyMedium, fontStyle = FontStyle.Italic, color = muted)
        shown != null ->
            Text(
                shown,
                style = SecretTextStyle.copy(fontSize = MaterialTheme.typography.bodyMedium.fontSize, lineHeight = MaterialTheme.typography.bodyMedium.lineHeight),
                color = MaterialTheme.colorScheme.onSurface,
            )
        else -> {
            val hidden = stringResource(R.string.state_hidden)
            Text("••••••••••", style = MaterialTheme.typography.bodyMedium, color = muted, modifier = Modifier.semantics { contentDescription = hidden })
        }
    }
}
