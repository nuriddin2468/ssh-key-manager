package dev.sshkeymanager.android.autofill

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.core.net.toUri
import androidx.lifecycle.compose.LifecycleResumeEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.sshkeymanager.android.R
import dev.sshkeymanager.android.ui.NoticeEffect
import dev.sshkeymanager.android.ui.components.ErrorText
import dev.sshkeymanager.android.ui.components.ScreenColumn
import dev.sshkeymanager.android.ui.components.SecondaryButton
import dev.sshkeymanager.android.ui.components.VaultTopBar

/** Turning autofill on and off, what it does, and the apps the user let have logins. */
@Composable
fun AutofillSettingsScreen(viewModel: AutofillSettingsViewModel, onBack: () -> Unit) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val snackbar = remember { SnackbarHostState() }
    val context = LocalContext.current
    NoticeEffect(viewModel.notice, snackbar)
    // Back from the system's settings, or after a while away.
    LifecycleResumeEffect(viewModel) {
        viewModel.refresh()
        onPauseOrDispose {}
    }
    Scaffold(
        topBar = { VaultTopBar(stringResource(R.string.autofill_settings_title), onBack = onBack) },
        snackbarHost = { SnackbarHost(snackbar) },
        containerColor = MaterialTheme.colorScheme.background,
    ) { padding ->
        ScreenColumn(Modifier.padding(padding), spacing = 12) {
            Status(state)
            when {
                !state.supported -> Unit
                state.on -> SecondaryButton(stringResource(R.string.autofill_turn_off), onClick = viewModel::turnOff)
                else ->
                    Button(
                        onClick = { turnOn(context) },
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                    ) { Text(stringResource(R.string.autofill_turn_on)) }
            }

            Section(stringResource(R.string.autofill_how_title))
            for (text in listOf(R.string.autofill_how_names, R.string.autofill_how_web, R.string.autofill_how_apps, R.string.autofill_how_locked)) {
                Text(stringResource(text), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurface)
            }

            Section(stringResource(R.string.autofill_apps_title))
            val apps = state.apps
            when {
                state.appsUnreadable -> {
                    ErrorText(stringResource(R.string.autofill_apps_damaged_settings))
                    SecondaryButton(stringResource(R.string.autofill_apps_reset), onClick = viewModel::resetApps)
                }
                apps == null -> Unit
                apps.isEmpty() ->
                    Text(
                        stringResource(R.string.autofill_apps_empty),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                else ->
                    apps.forEachIndexed { index, app ->
                        if (index > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        AppRow(app, onForget = { viewModel.forget(app) })
                    }
            }
        }
    }
}

/** Whether autofill is on, as a notice at the top. */
@Composable
private fun Status(state: AutofillSettingsState) {
    val (title, body) =
        when {
            !state.supported -> R.string.autofill_status_off to R.string.autofill_unsupported
            state.on -> R.string.autofill_status_on to R.string.autofill_status_on_body
            else -> R.string.autofill_status_off to R.string.autofill_status_off_body
        }
    Row(
        modifier =
            Modifier
                .fillMaxWidth()
                .clip(MaterialTheme.shapes.medium)
                .background(MaterialTheme.colorScheme.surfaceContainer)
                .border(1.dp, MaterialTheme.colorScheme.outlineVariant, MaterialTheme.shapes.medium)
                .padding(16.dp)
                .semantics(mergeDescendants = true) {},
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Icon(
            if (state.on) Icons.Outlined.CheckCircle else Icons.Outlined.Info,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.primary,
        )
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(stringResource(title), style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onSurface)
            Text(stringResource(body), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun AppRow(app: AllowedAppRow, onForget: () -> Unit) {
    val name = app.label ?: app.packageName
    val forget = stringResource(R.string.autofill_forget_label, name)
    Row(
        modifier = Modifier.fillMaxWidth().heightIn(min = 56.dp).padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f).semantics(mergeDescendants = true) {}, verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(name, style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onSurface)
            if (app.label != null) {
                Text(app.packageName, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            if (app.logins.isNotEmpty()) {
                Text(
                    app.logins.joinToString(", "),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        TextButton(onClick = onForget, modifier = Modifier.semantics { contentDescription = forget }) {
            Text(stringResource(R.string.autofill_forget))
        }
    }
}

@Composable
private fun Section(title: String) {
    Text(
        text = title,
        style = MaterialTheme.typography.labelLarge,
        color = MaterialTheme.colorScheme.primary,
        modifier = Modifier.padding(top = 16.dp).semantics { heading() },
    )
}

/** Android's own screen for choosing the autofill service, with this app picked. */
private fun turnOn(context: Context) {
    val intent = Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE, "package:${context.packageName}".toUri())
    try {
        context.startActivity(intent)
    } catch (_: ActivityNotFoundException) {
        context.startActivity(Intent(Settings.ACTION_SETTINGS))
    }
}

/** The Settings row that opens [AutofillSettingsScreen], with whether autofill is on. */
@Composable
fun AutofillSettingsRow(onClick: () -> Unit) {
    val context = LocalContext.current
    val status = remember(context) { SystemAutofillStatus(context) }
    var on by remember { mutableStateOf(status.isOn()) }
    LifecycleResumeEffect(status) {
        on = status.isOn()
        onPauseOrDispose {}
    }
    Row(
        modifier =
            Modifier
                .fillMaxWidth()
                .heightIn(min = 56.dp)
                .clickable(role = Role.Button, onClick = onClick)
                .padding(vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(stringResource(R.string.autofill_settings_title), style = MaterialTheme.typography.titleMedium)
            Text(
                stringResource(R.string.settings_autofill_body),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Text(
            stringResource(if (on) R.string.settings_autofill_on else R.string.settings_autofill_off),
            style = MaterialTheme.typography.labelLarge,
            color = if (on) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}
