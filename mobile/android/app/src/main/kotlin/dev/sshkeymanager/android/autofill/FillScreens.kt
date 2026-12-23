package dev.sshkeymanager.android.autofill

import android.os.Build
import androidx.activity.compose.BackHandler
import androidx.activity.compose.LocalActivity
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import dev.sshkeymanager.android.AppGraph
import dev.sshkeymanager.android.R
import dev.sshkeymanager.android.biometric.Prompter
import dev.sshkeymanager.android.biometric.SystemPrompter
import dev.sshkeymanager.android.core.FillRefusal
import dev.sshkeymanager.android.core.FillOffer
import dev.sshkeymanager.android.core.Login
import dev.sshkeymanager.android.generator.RustPasswordTools
import dev.sshkeymanager.android.logins.Monogram
import dev.sshkeymanager.android.ui.components.ContentMaxWidth
import dev.sshkeymanager.android.ui.components.EmptyState
import dev.sshkeymanager.android.ui.components.LocalUse
import dev.sshkeymanager.android.ui.components.NoKeyboardLearning
import dev.sshkeymanager.android.ui.components.ScreenGutter
import dev.sshkeymanager.android.ui.components.VaultTopBar
import dev.sshkeymanager.android.unlock.UnlockScreen
import dev.sshkeymanager.android.unlock.UnlockViewModel
import dev.sshkeymanager.android.vault.VaultState

/**
 * The fill, over the app that asked: the app's lock screen while the vault
 * is locked, then the list to pick from or a question, as [FillViewModel]
 * says. `onFilled` hands the values on and returns `false` when the login
 * had nothing to put in the fields.
 */
@Composable
fun FillApp(graph: AppGraph, viewModel: FillViewModel, onFilled: (Filled) -> Boolean, onCancel: () -> Unit) {
    val session = graph.session
    val state by session.vaultState.collectAsStateWithLifecycle()
    val activity = LocalActivity.current
    val prompter: Prompter = remember(activity) { activity?.let(::SystemPrompter) ?: Prompter { _, _ -> error("no activity") } }
    var empty by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) { session.start() }
    LaunchedEffect(state) { if (state is VaultState.Unlocked) viewModel.start() else viewModel.reset() }
    LaunchedEffect(viewModel) {
        viewModel.filled.collect { filled -> if (!onFilled(filled)) empty = true }
    }
    BackHandler { onCancel() }

    val touch: () -> Unit = remember(session) { session::touch }
    NoKeyboardLearning(onInput = touch) {
        CompositionLocalProvider(LocalUse provides touch) {
            when (val current = state) {
                VaultState.Loading -> Unit
                VaultState.Missing, VaultState.Received, is VaultState.Unreadable ->
                    Message(stringResource(R.string.autofill_no_vault_title), stringResource(R.string.autofill_no_vault_body), onCancel)
                is VaultState.Locked -> UnlockScreen(current, viewModel { UnlockViewModel(session, RustPasswordTools) }, prompter)
                VaultState.Unlocked ->
                    if (empty) {
                        Message(null, stringResource(R.string.autofill_nothing_to_fill), onCancel)
                    } else {
                        Steps(viewModel, onCancel)
                    }
            }
        }
    }
}

@Composable
private fun Steps(viewModel: FillViewModel, onCancel: () -> Unit) {
    val step by viewModel.step.collectAsStateWithLifecycle()
    when (val current = step) {
        // Quick: the app that asked stays in view behind it.
        FillStep.Working -> Unit
        is FillStep.Pick -> PickScreen(current, onQuery = viewModel::search, onPick = viewModel::pick, onCancel = onCancel)
        is FillStep.Confirm -> {
            current.back?.let { PickScreen(it, onQuery = {}, onPick = {}, onCancel = onCancel) }
            ConfirmDialog(current, onFill = viewModel::confirm, onDecline = { if (!viewModel.decline()) onCancel() })
        }
        is FillStep.Refused -> RefusedDialog(current, onClose = onCancel)
        is FillStep.Failed -> Message(null, stringResource(current.message), onCancel)
    }
}

/** How the user is told where the login goes. */
@Composable
private fun Where.shown(): String =
    when (this) {
        is Where.Page -> host
        is Where.Browser -> name
        is Where.App -> label
    }

@Composable
private fun PickScreen(pick: FillStep.Pick, onQuery: (String) -> Unit, onPick: (String) -> Unit, onCancel: () -> Unit) {
    Scaffold(
        topBar = { VaultTopBar(stringResource(R.string.autofill_pick_title), onBack = onCancel) },
        containerColor = MaterialTheme.colorScheme.background,
    ) { padding ->
        Box(Modifier.padding(padding).fillMaxSize(), contentAlignment = Alignment.TopCenter) {
            LazyColumn(Modifier.widthIn(max = ContentMaxWidth).fillMaxWidth()) {
                item {
                    Text(
                        text = stringResource(R.string.autofill_pick_for, pick.where.shown()),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(horizontal = ScreenGutter),
                    )
                }
                item { SearchField(pick.query, onQuery) }
                val suggested = pick.shownSuggested
                val shown = pick.shown
                if (suggested.isNotEmpty()) {
                    item { SectionTitle(stringResource(R.string.autofill_suggested)) }
                    items(suggested, key = { "s" + it.id }) { offer -> OfferRow(offer, onPick) }
                    if (shown.isNotEmpty()) item { SectionTitle(stringResource(R.string.autofill_all)) }
                }
                items(shown, key = { it.id }) { login -> LoginRow(login, onPick) }
                if (suggested.isEmpty() && shown.isEmpty()) {
                    item {
                        EmptyState(
                            null,
                            if (pick.query.isBlank()) {
                                stringResource(R.string.autofill_no_logins)
                            } else {
                                stringResource(R.string.logins_no_match, pick.query.trim())
                            },
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun SearchField(query: String, onQuery: (String) -> Unit) {
    OutlinedTextField(
        value = query,
        onValueChange = onQuery,
        modifier = Modifier.fillMaxWidth().padding(horizontal = ScreenGutter, vertical = 8.dp),
        label = { Text(stringResource(R.string.logins_search)) },
        placeholder = { Text(stringResource(R.string.logins_search_hint)) },
        leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) },
        trailingIcon = {
            if (query.isNotEmpty()) {
                IconButton(onClick = { onQuery("") }) {
                    Icon(Icons.Filled.Clear, contentDescription = stringResource(R.string.logins_clear_search))
                }
            }
        },
        singleLine = true,
        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, imeAction = ImeAction.Search),
    )
}

@Composable
private fun SectionTitle(text: String) {
    Text(
        text = text,
        style = MaterialTheme.typography.labelLarge,
        color = MaterialTheme.colorScheme.primary,
        modifier = Modifier.padding(horizontal = ScreenGutter, vertical = 8.dp).semantics { heading() },
    )
}

@Composable
private fun OfferRow(offer: FillOffer, onPick: (String) -> Unit) = PickRow(offer.title, offer.username, onClick = { onPick(offer.id) })

@Composable
private fun LoginRow(login: Login, onPick: (String) -> Unit) =
    PickRow(login.title, login.username.ifEmpty { login.url }, onClick = { onPick(login.id) })

@Composable
private fun PickRow(title: String, subtitle: String, onClick: () -> Unit) {
    val shownTitle = title.ifBlank { stringResource(R.string.autofill_untitled) }
    ListItem(
        onClick = onClick,
        modifier = Modifier.padding(horizontal = 4.dp),
        supportingContent = subtitle.takeIf { it.isNotBlank() }?.let { { Text(it, maxLines = 1, overflow = TextOverflow.Ellipsis) } },
        leadingContent = { Monogram(shownTitle) },
        colors = ListItemDefaults.colors(containerColor = MaterialTheme.colorScheme.background),
    ) {
        Text(shownTitle, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

@Composable
private fun ConfirmDialog(confirm: FillStep.Confirm, onFill: () -> Unit, onDecline: () -> Unit) {
    val where = confirm.where
    val (title, body) =
        when (val ask = confirm.ask) {
            Ask.App -> {
                val app = where as? Where.App
                stringResource(R.string.autofill_confirm_app_title, confirm.title, where.shown()) to
                    stringResource(R.string.autofill_confirm_app_body, app?.packageName.orEmpty())
            }
            Ask.Again ->
                stringResource(
                    // A page is filled "on" a site, an app "into" the app.
                    if (where is Where.Page) R.string.autofill_confirm_site_title else R.string.autofill_confirm_app_title,
                    confirm.title,
                    where.shown(),
                ) to stringResource(R.string.autofill_confirm_again_body)
            is Ask.Site ->
                if (where is Where.Browser) {
                    stringResource(R.string.autofill_confirm_browser_title, confirm.title, where.name) to
                        stringResource(R.string.autofill_confirm_browser_body, where.name)
                } else {
                    stringResource(R.string.autofill_confirm_site_title, confirm.title, where.shown()) to
                        if (ask.savedFor.isEmpty()) {
                            stringResource(R.string.autofill_confirm_site_body_none)
                        } else {
                            stringResource(R.string.autofill_confirm_site_body, ask.savedFor)
                        }
                }
        }
    AlertDialog(
        onDismissRequest = onDecline,
        title = {
            ObscuredTouchesDropped()
            Text(title, modifier = Modifier.semantics { heading() })
        },
        text = { Text(body) },
        confirmButton = {
            TextButton(onClick = onFill) {
                Text(
                    stringResource(if (confirm.ask is Ask.Site) R.string.autofill_fill_anyway else R.string.autofill_fill),
                    fontWeight = FontWeight.SemiBold,
                )
            }
        },
        dismissButton = { TextButton(onClick = onDecline) { Text(stringResource(R.string.autofill_dont_fill)) } },
    )
}

@Composable
private fun RefusedDialog(refused: FillStep.Refused, onClose: () -> Unit) {
    val where = refused.where
    val app = where as? Where.App
    val name = where.shown()
    val packageName = app?.packageName.orEmpty()
    AlertDialog(
        onDismissRequest = onClose,
        title = {
            ObscuredTouchesDropped()
            Text(stringResource(R.string.autofill_refused_dialog_title), modifier = Modifier.semantics { heading() })
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                when (refused.reason) {
                    FillRefusal.APP_CHANGED -> {
                        Text(stringResource(R.string.autofill_refused_changed, name, packageName))
                        Text(stringResource(R.string.autofill_refused_reinstalled))
                    }
                    FillRefusal.APP_UNVERIFIED -> Text(stringResource(R.string.autofill_refused_unverified, name, packageName))
                    FillRefusal.FAKE_BROWSER -> Text(stringResource(R.string.autofill_refused_fake_browser, name, packageName))
                    FillRefusal.INSECURE_PAGE -> Text(stringResource(R.string.autofill_refused_insecure, name))
                }
            }
        },
        confirmButton = { TextButton(onClick = onClose) { Text(stringResource(R.string.action_close)) } },
    )
}

@Composable
private fun Message(title: String?, body: String, onClose: () -> Unit) {
    AlertDialog(
        onDismissRequest = onClose,
        title = title?.let { { Text(it, modifier = Modifier.semantics { heading() }) } },
        text = {
            ObscuredTouchesDropped()
            Text(body)
        },
        confirmButton = { TextButton(onClick = onClose) { Text(stringResource(R.string.action_close)) } },
    )
}

/**
 * Before Android 12, drops touches that passed through another app's window
 * in the dialog this is in, as the activity does in its own window: a dialog
 * is a window of its own, which the app below could otherwise cover with a
 * see-through overlay and have the user tap *Fill* blindly. From Android 12
 * the activity hides other apps' overlays instead.
 */
@Composable
private fun ObscuredTouchesDropped() {
    val view = LocalView.current
    DisposableEffect(view) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) view.rootView.filterTouchesWhenObscured = true
        onDispose {}
    }
}
