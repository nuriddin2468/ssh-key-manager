package dev.sshkeymanager.android.ui

import android.os.SystemClock
import androidx.activity.compose.BackHandler
import androidx.activity.compose.LocalActivity
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.SnackbarResult
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.runtime.key
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.LocalViewModelStoreOwner
import androidx.lifecycle.viewmodel.compose.viewModel
import dev.sshkeymanager.android.AppGraph
import dev.sshkeymanager.android.DebugTools
import dev.sshkeymanager.android.R
import dev.sshkeymanager.android.autofill.AppLabels
import dev.sshkeymanager.android.autofill.AutofillSettingsScreen
import dev.sshkeymanager.android.autofill.AutofillSettingsViewModel
import dev.sshkeymanager.android.autofill.SystemAutofillStatus
import dev.sshkeymanager.android.biometric.Prompter
import dev.sshkeymanager.android.biometric.SystemPrompter
import dev.sshkeymanager.android.core.coreVersion
import dev.sshkeymanager.android.envs.EnvironmentScreen
import dev.sshkeymanager.android.envs.EnvironmentViewModel
import dev.sshkeymanager.android.envs.EnvironmentsScreen
import dev.sshkeymanager.android.envs.EnvironmentsViewModel
import dev.sshkeymanager.android.generator.GeneratorScreen
import dev.sshkeymanager.android.generator.GeneratorViewModel
import dev.sshkeymanager.android.generator.RustPasswordTools
import dev.sshkeymanager.android.logins.DetailScreen
import dev.sshkeymanager.android.logins.DetailViewModel
import dev.sshkeymanager.android.logins.EditScreen
import dev.sshkeymanager.android.logins.EditViewModel
import dev.sshkeymanager.android.logins.LoginsScreen
import dev.sshkeymanager.android.logins.LoginsViewModel
import dev.sshkeymanager.android.settings.SettingsScreen
import dev.sshkeymanager.android.settings.SettingsViewModel
import dev.sshkeymanager.android.core.ReceivedVault
import dev.sshkeymanager.android.devices.AutoNotice
import dev.sshkeymanager.android.devices.DevicesScreen
import dev.sshkeymanager.android.devices.Hold
import dev.sshkeymanager.android.devices.DevicesViewModel
import dev.sshkeymanager.android.history.SyncHistoryScreen
import dev.sshkeymanager.android.history.SyncHistoryViewModel
import dev.sshkeymanager.android.history.SyncRecordScreen
import dev.sshkeymanager.android.history.SyncRecordViewModel
import dev.sshkeymanager.android.history.UndoScreen
import dev.sshkeymanager.android.history.UndoViewModel
import dev.sshkeymanager.android.biometric.Availability
import dev.sshkeymanager.android.pairing.PairingFlow
import dev.sshkeymanager.android.pairing.PairingViewModel
import dev.sshkeymanager.android.setup.DebugCard
import dev.sshkeymanager.android.setup.ReceivedScreen
import dev.sshkeymanager.android.setup.SetupScreen
import dev.sshkeymanager.android.setup.SetupViewModel
import dev.sshkeymanager.android.terminal.CoreHosts
import dev.sshkeymanager.android.terminal.KeyPrompter
import dev.sshkeymanager.android.terminal.PhoneKeyScreen
import dev.sshkeymanager.android.terminal.PhoneKeyViewModel
import dev.sshkeymanager.android.terminal.ServerDetailScreen
import dev.sshkeymanager.android.terminal.ServerDetailViewModel
import dev.sshkeymanager.android.terminal.ServersScreen
import dev.sshkeymanager.android.terminal.ServersViewModel
import dev.sshkeymanager.android.terminal.SystemKeyPrompter
import dev.sshkeymanager.android.terminal.TerminalScreen
import dev.sshkeymanager.android.ui.components.Heading
import dev.sshkeymanager.android.ui.components.LocalUse
import dev.sshkeymanager.android.ui.components.NoKeyboardLearning
import dev.sshkeymanager.android.ui.components.ScreenColumn
import dev.sshkeymanager.android.ui.components.SecondaryButton
import dev.sshkeymanager.android.ui.components.UserConfirm
import dev.sshkeymanager.android.unlock.UnlockScreen
import dev.sshkeymanager.android.unlock.UnlockViewModel
import dev.sshkeymanager.android.vault.VaultSession
import dev.sshkeymanager.android.vault.VaultState
import dev.sshkeymanager.android.update.UpdateBanner
import dev.sshkeymanager.android.update.UpdateDialogs
import dev.sshkeymanager.android.update.UpdateSettings
import dev.sshkeymanager.android.update.rememberUpdateFlow
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.launch

/** The app: whichever screen the vault's state calls for. */
@Composable
fun VaultApp(graph: AppGraph) {
    val session = graph.session
    val state by session.vaultState.collectAsStateWithLifecycle()
    val activity = LocalActivity.current
    val prompter: Prompter = remember(activity) { activity?.let(::SystemPrompter) ?: Prompter { _, _ -> error("no activity") } }
    val keyPrompter: KeyPrompter = remember(activity) { activity?.let(::SystemKeyPrompter) ?: KeyPrompter { _, _ -> error("no activity") } }
    val navigator: Navigator = viewModel()
    val scope = rememberCoroutineScope()
    LaunchedEffect(Unit) { session.start() }
    // Locking drops every screen of the open vault, and what they held.
    LaunchedEffect(state) { if (state !is VaultState.Unlocked) navigator.reset() }

    val touch: () -> Unit = remember(session) { session::touch }
    NoKeyboardLearning(onInput = touch) {
        CompositionLocalProvider(LocalUse provides touch) {
            when (val current = state) {
                VaultState.Loading -> Box(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background))
                VaultState.Missing -> {
                    val cache = LocalContext.current.cacheDir
                    val testVault = DebugTools.testVault(graph, cache)
                    PairingFlow(
                        viewModel = viewModel { PairingViewModel(graph.pairing, graph.networks, onReceived = session::load) },
                        debugCard = testVault?.let { load -> { DebugCard { scope.launch { load() } } } },
                    )
                }
                VaultState.Received -> ReceivedThenSetup(graph)
                is VaultState.Locked -> UnlockScreen(current, viewModel { UnlockViewModel(session, RustPasswordTools) }, prompter)
                VaultState.Unlocked -> UnlockedApp(graph, navigator, prompter, keyPrompter)
                is VaultState.Unreadable -> UnreadableScreen(onRetry = { scope.launch { session.load() } })
            }
        }
    }
}

@Composable
private fun UnlockedApp(graph: AppGraph, navigator: Navigator, prompter: Prompter, keyPrompter: KeyPrompter) {
    val session = graph.session
    val entry = navigator.top
    // Whether an update would close SSH sessions is asked before it starts.
    val updates = rememberUpdateFlow(graph.updates) { graph.terminals.live.value.size }
    UpdateDialogs(updates)
    BackHandler(enabled = navigator.entries.size > 1) { navigator.pop() }
    val back: () -> Unit = { navigator.pop() }
    val snackbar = remember { SnackbarHostState() }
    AutoSyncNotices(graph.autoSync.notices, snackbar, navigator)
    // What no automatic sync takes the phone's turn from, while it is on top.
    val hold =
        when (entry.route) {
            Route.AddAgain, Route.GiveVault -> Hold.CODE
            is Route.SyncUndo -> Hold.UNDO
            else -> null
        }
    DisposableEffect(hold) {
        hold?.let { graph.autoSync.hold(it, true) }
        onDispose { hold?.let { graph.autoSync.hold(it, false) } }
    }
    CompositionLocalProvider(LocalViewModelStoreOwner provides entry, LocalAppSnackbar provides snackbar) {
        key(entry.key) {
            when (val route = entry.route) {
                Route.Logins ->
                    LoginsScreen(
                        viewModel = viewModel { LoginsViewModel(session) },
                        prompter = prompter,
                        onOpen = { navigator.push(Route.Detail(it)) },
                        onAdd = { navigator.push(Route.Edit(null)) },
                        onGenerator = { navigator.push(Route.Generator) },
                        onSettings = { navigator.push(Route.Settings) },
                        onServers = { navigator.push(Route.Servers) },
                        onEnvironments = { navigator.push(Route.Environments) },
                        onDevices = { navigator.push(Route.Devices) },
                        banner = { offers -> UpdateBanner(updates, offers) },
                    )
                is Route.Detail ->
                    DetailScreen(
                        viewModel = viewModel { DetailViewModel(route.id, session, graph.clipboard, SystemClock::elapsedRealtime) },
                        onBack = back,
                        onEdit = { navigator.push(Route.Edit(route.id)) },
                    )
                is Route.Edit ->
                    EditScreen(
                        viewModel = viewModel { EditViewModel(route.id, session) },
                        onBack = back,
                        onSaved = { id ->
                            navigator.pop()
                            // A new entry opens; an edited one is already under the form.
                            if (route.id == null) navigator.push(Route.Detail(id))
                        },
                    )
                Route.Generator ->
                    GeneratorScreen(
                        viewModel = viewModel { GeneratorViewModel(RustPasswordTools, graph.clipboard) },
                        onBack = back,
                    )
                Route.Devices ->
                    DevicesScreen(
                        viewModel = viewModel {
                            DevicesViewModel(
                                bridge = graph.syncing,
                                discovery = graph.discovery,
                                networks = graph.networks,
                                access = graph.localNetwork,
                                onUse = session::touch,
                                onChanged = { session.changed() },
                                firstSync = graph.firstSync,
                                // The list, not the record: it opens no copy.
                                undone = { id -> graph.history.list().any { it.id == id && it.undone != null } },
                                auto = graph.autoSync,
                            )
                        },
                        confirm = rememberConfirm(session, prompter),
                        onBack = back,
                        onAddAgain = { navigator.push(Route.AddAgain) },
                        onGiveVault = { navigator.push(Route.GiveVault) },
                        onHistory = { navigator.push(Route.SyncHistory) },
                        onUndo = { id -> navigator.push(Route.SyncUndo(id)) },
                    )
                Route.SyncHistory ->
                    SyncHistoryScreen(
                        viewModel = viewModel { SyncHistoryViewModel(graph.history, Dispatchers.IO) },
                        onBack = back,
                        onOpen = { id -> navigator.push(Route.SyncRecord(id)) },
                    )
                is Route.SyncRecord ->
                    SyncRecordScreen(
                        viewModel = viewModel { SyncRecordViewModel(route.id, graph.history, Dispatchers.IO) },
                        onBack = back,
                        onUndo = { navigator.push(Route.SyncUndo(route.id)) },
                    )
                is Route.SyncUndo ->
                    UndoScreen(
                        viewModel = viewModel {
                            UndoViewModel(
                                route.id,
                                graph.history,
                                Dispatchers.IO,
                                // An Undo is a change here: the user's other devices get it.
                                onChanged = {
                                    session.changed()
                                    graph.autoSync.changed()
                                },
                                turn = graph.autoSync,
                            )
                        },
                        onBack = back,
                        // Back to what opened it: the sync, or the devices from a sync's summary.
                        onDone = back,
                    )
                Route.GiveVault ->
                    PairingFlow(
                        viewModel = viewModel { PairingViewModel(graph.pairing, graph.networks, onReceived = {}, giving = true) },
                        debugCard = null,
                        onLeave = back,
                        give = rememberConfirm(session, prompter),
                        onGiven = { computer, key ->
                            graph.firstSync.expect(key, computer)
                            navigator.pop()
                        },
                    )
                Route.AddAgain ->
                    PairingFlow(
                        viewModel = viewModel { PairingViewModel(graph.pairing, graph.networks, onReceived = {}) },
                        debugCard = null,
                        again = true,
                        onLeave = back,
                    )
                Route.Settings ->
                    SettingsScreen(
                        viewModel = viewModel { SettingsViewModel(session, graph.settings, coreVersion()) },
                        prompter = prompter,
                        onBack = back,
                        onAutofill = { navigator.push(Route.Autofill) },
                        updates = { UpdateSettings(updates) },
                    )
                Route.Autofill -> {
                    val context = LocalContext.current
                    AutofillSettingsScreen(
                        viewModel =
                            viewModel {
                                AutofillSettingsViewModel(session, graph.autofill, SystemAutofillStatus(context), AppLabels(context)::of)
                            },
                        onBack = back,
                    )
                }
                Route.Servers -> {
                    LaunchedEffect(Unit) { DebugTools.onServers() }
                    ServersScreen(
                        viewModel = viewModel { ServersViewModel(CoreHosts(graph.hostStore), Dispatchers.IO) },
                        sessions = graph.terminals,
                        prompter = keyPrompter,
                        onBack = back,
                        onOpenSession = { id -> navigator.push(Route.Terminal(id)) },
                        onPhoneKey = { navigator.push(Route.PhoneKey) },
                        onDetails = { alias -> navigator.push(Route.ServerDetail(alias)) },
                    )
                }
                is Route.ServerDetail ->
                    ServerDetailScreen(
                        viewModel =
                            viewModel {
                                ServerDetailViewModel(
                                    alias = route.alias,
                                    hosts = CoreHosts(graph.hostStore),
                                    io = Dispatchers.IO,
                                    login = { alias -> session.read { serverLogin(alias) } },
                                    users = graph.userNames,
                                    onChange = { graph.autoSync.changed() },
                                )
                            },
                        alias = route.alias,
                        sessions = graph.terminals,
                        prompter = keyPrompter,
                        onBack = back,
                        onOpenSession = { id -> navigator.push(Route.Terminal(id)) },
                        onOpenLogin = { id -> navigator.push(Route.Detail(id)) },
                    )
                Route.Environments ->
                    EnvironmentsScreen(
                        viewModel = viewModel { EnvironmentsViewModel(session) },
                        onBack = back,
                        onOpen = { id -> navigator.push(Route.Environment(id)) },
                    )
                is Route.Environment ->
                    EnvironmentScreen(
                        viewModel = viewModel { EnvironmentViewModel(route.id, session, graph.clipboard, SystemClock::elapsedRealtime) },
                        onBack = back,
                    )
                is Route.Terminal -> {
                    val tab = graph.terminals.find(route.tab)
                    if (tab == null) {
                        // Closed meanwhile (from the notification, say).
                        LaunchedEffect(route) { navigator.pop() }
                    } else {
                        TerminalScreen(
                            tab = tab,
                            sessions = graph.terminals,
                            prompter = keyPrompter,
                            onBack = back,
                            onSwitch = { id ->
                                navigator.pop()
                                navigator.push(Route.Terminal(id))
                            },
                            onServers = {
                                navigator.popTo { it == Route.Servers }
                                if (navigator.top.route != Route.Servers) navigator.push(Route.Servers)
                            },
                        )
                    }
                }
                Route.PhoneKey ->
                    PhoneKeyScreen(
                        viewModel = viewModel { PhoneKeyViewModel(graph.phoneKeys, Dispatchers.IO) },
                        clipboard = graph.clipboard,
                        onBack = back,
                    )
            }
        }
    }
}

/** How the user confirms what only they may do: with the fingerprint, if fingerprint unlock is on, or the master password. */
@Composable
private fun rememberConfirm(session: VaultSession, prompter: Prompter): UserConfirm =
    remember(session, prompter) {
        val (availability, on) = session.fingerprintStatus()
        UserConfirm(fingerprint = on && availability == Availability.AVAILABLE) { text, use ->
            session.withFingerprintKey(prompter, text, use)
        }
    }

/**
 * What an automatic sync tells, on whichever screen is in front: what it
 * changed here, with Undo…, or that changes or a question about a lost
 * device wait, with Open for My devices (on My devices, without it: what
 * waits shows there).
 */
@Composable
internal fun AutoSyncNotices(notices: Flow<AutoNotice>, snackbar: SnackbarHostState, navigator: Navigator) {
    val resources = LocalResources.current
    LaunchedEffect(notices) {
        notices.collect { notice ->
            val (text, action, open) =
                when (notice) {
                    is AutoNotice.Synced ->
                        Triple(
                            resources.getQuantityString(R.plurals.auto_synced, notice.changes, notice.peer, notice.changes),
                            notice.record?.let { resources.getString(R.string.auto_undo) },
                            notice.record?.let { Route.SyncUndo(it) },
                        )
                    is AutoNotice.Waits, is AutoNotice.Asks -> {
                        // On My devices too, where the row says it: a screen
                        // reader hears of a row that changed by itself only
                        // here (WCAG 4.1.3). There, nothing to open.
                        val there = navigator.top.route == Route.Devices
                        Triple(
                            when (notice) {
                                is AutoNotice.Waits -> resources.getString(R.string.auto_waits, notice.peer)
                                is AutoNotice.Asks -> resources.getString(R.string.loss_notice, notice.by, notice.device)
                            },
                            if (there) null else resources.getString(R.string.auto_waits_open),
                            Route.Devices.takeUnless { there },
                        )
                    }
                }
            snackbar.currentSnackbarData?.dismiss()
            launch {
                val result = snackbar.showSnackbar(text, actionLabel = action, duration = SnackbarDuration.Long)
                if (result == SnackbarResult.ActionPerformed && open != null) navigator.push(open)
            }
        }
    }
}

/** What came from the computer, then this phone's master password for it. */
@Composable
private fun ReceivedThenSetup(graph: AppGraph) {
    val session = graph.session
    val scope = rememberCoroutineScope()
    var keep by rememberSaveable { mutableStateOf(false) }
    // Read before anything shows: no title flashes by while it is read.
    var loaded by remember { mutableStateOf(false) }
    var received by remember { mutableStateOf<ReceivedVault?>(null) }
    LaunchedEffect(Unit) {
        received = session.received()
        loaded = true
    }
    when {
        keep -> SetupScreen(viewModel { SetupViewModel(session, RustPasswordTools) })
        !loaded -> Box(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background))
        else -> ReceivedScreen(received, onKeep = { keep = true }, onDiscard = { scope.launch { session.discardReceived() } })
    }
}

@Composable
private fun UnreadableScreen(onRetry: () -> Unit) {
    Scaffold(containerColor = MaterialTheme.colorScheme.background) { padding ->
        ScreenColumn(Modifier.padding(padding), spacing = 20) {
            Heading(stringResource(R.string.unreadable_title), stringResource(R.string.unreadable_body))
            SecondaryButton(stringResource(R.string.action_retry), onClick = onRetry)
        }
    }
}
