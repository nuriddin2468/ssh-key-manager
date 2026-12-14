package dev.sshkeymanager.android.envs

import dev.sshkeymanager.android.ui.AppSnackbarHost
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.ListItem
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.sshkeymanager.android.R
import dev.sshkeymanager.android.core.EnvProject
import dev.sshkeymanager.android.core.EnvSection
import dev.sshkeymanager.android.core.Environment
import dev.sshkeymanager.android.ui.components.ContentMaxWidth
import dev.sshkeymanager.android.ui.components.EmptyState
import dev.sshkeymanager.android.ui.components.ErrorText
import dev.sshkeymanager.android.ui.components.ScreenGutter
import dev.sshkeymanager.android.ui.components.VaultTopBar
import dev.sshkeymanager.android.ui.theme.AppTheme
import dev.sshkeymanager.android.ui.theme.tone

/**
 * The vault's environments, as computers group them: Personal first, then
 * the projects by name, each by part (named only when there are two or
 * more), the stages from development to production. Read only.
 */
@Composable
fun EnvironmentsScreen(viewModel: EnvironmentsViewModel, onBack: () -> Unit, onOpen: (String) -> Unit) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    Scaffold(
        snackbarHost = { AppSnackbarHost() },
        topBar = { VaultTopBar(title = stringResource(R.string.envs_title), onBack = onBack) },
        containerColor = MaterialTheme.colorScheme.background,
    ) { padding ->
        Box(Modifier.fillMaxSize().padding(padding), contentAlignment = Alignment.TopCenter) {
            LazyColumn(
                modifier = Modifier.widthIn(max = ContentMaxWidth).fillMaxSize(),
                contentPadding = PaddingValues(bottom = 24.dp),
            ) {
                state.error?.let { error ->
                    item(key = "error") { ErrorText(stringResource(error), Modifier.padding(horizontal = ScreenGutter, vertical = 16.dp)) }
                }
                if (!state.loading && state.error == null && state.sections.isEmpty()) {
                    item(key = "empty") { EmptyState(stringResource(R.string.envs_empty_title), stringResource(R.string.envs_empty_body)) }
                }
                state.sections.forEach { section -> section(section, onOpen) }
            }
        }
    }
}

private fun androidx.compose.foundation.lazy.LazyListScope.section(section: EnvSection, onOpen: (String) -> Unit) {
    val key = section.project?.id ?: "personal"
    item(key = "section-$key") { ProjectHeading(section.project) }
    // Parts are named only when there are two or more, as on computers.
    val named = section.parts.size > 1
    section.parts.forEach { part ->
        if (named) item(key = "part-$key-${part.part}") { PartHeading(part.part) }
        items(part.environments, key = { "env-${it.id}" }) { environment ->
            EnvironmentRow(environment, indented = named, onClick = { onOpen(environment.id) })
        }
    }
    item(key = "divider-$key") { HorizontalDivider(Modifier.padding(top = 8.dp), color = MaterialTheme.colorScheme.outlineVariant) }
}

/** A project's name with its colour, or Personal. */
@Composable
private fun ProjectHeading(project: EnvProject?) {
    Row(
        modifier =
            Modifier
                .fillMaxWidth()
                .heightIn(min = 48.dp)
                .padding(horizontal = ScreenGutter)
                .padding(top = 8.dp)
                .semantics(mergeDescendants = true) { heading() },
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        ProjectDot(project)
        Text(
            text = project?.name ?: stringResource(R.string.envs_personal),
            style = MaterialTheme.typography.titleSmall,
            color = MaterialTheme.colorScheme.onBackground,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

/** A project's colour beside its name; Personal's is neutral. */
@Composable
fun ProjectDot(project: EnvProject?) {
    val modifier = Modifier.size(10.dp).clip(CircleShape)
    if (project != null) {
        Box(modifier.background(project.color.tone(AppTheme.dark)))
    } else {
        Box(modifier.background(MaterialTheme.colorScheme.onSurfaceVariant))
    }
}

@Composable
private fun PartHeading(part: String) {
    Text(
        text = part.ifEmpty { stringResource(R.string.envs_no_part) },
        style = MaterialTheme.typography.labelLarge.copy(fontFamily = FontFamily.Monospace),
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        maxLines = 1,
        overflow = TextOverflow.Ellipsis,
        modifier = Modifier.padding(start = ScreenGutter + 20.dp, end = ScreenGutter, top = 8.dp, bottom = 2.dp).semantics { heading() },
    )
}

@Composable
private fun EnvironmentRow(environment: Environment, indented: Boolean, onClick: () -> Unit) {
    ListItem(
        onClick = onClick,
        modifier = Modifier.padding(start = if (indented) 24.dp else 4.dp, end = 4.dp),
        supportingContent = { Text(counts(environment), maxLines = 1, overflow = TextOverflow.Ellipsis) },
        colors = ListItemDefaults.colors(containerColor = MaterialTheme.colorScheme.background),
    ) {
        Text(environment.name, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

/** "4 variables · 2 secret". */
@Composable
fun counts(environment: Environment): String {
    val count = environment.variableCount.toInt()
    val secrets = environment.secretCount.toInt()
    return if (secrets > 0) {
        pluralStringResource(R.plurals.envs_variables_secret, count, count, secrets)
    } else {
        pluralStringResource(R.plurals.envs_variables, count, count)
    }
}
