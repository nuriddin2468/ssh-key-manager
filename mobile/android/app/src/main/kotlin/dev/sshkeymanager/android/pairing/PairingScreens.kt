package dev.sshkeymanager.android.pairing

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.StringRes
import androidx.camera.view.LifecycleCameraController
import androidx.camera.view.PreviewView
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.sshkeymanager.android.R
import dev.sshkeymanager.android.core.Failure
import dev.sshkeymanager.android.core.Step
import dev.sshkeymanager.android.device.DeviceIdentity
import dev.sshkeymanager.android.ui.AppSnackbarHost
import dev.sshkeymanager.android.ui.components.AppTile
import dev.sshkeymanager.android.ui.components.Heading
import dev.sshkeymanager.android.ui.components.ScreenColumn
import dev.sshkeymanager.android.ui.components.SecondaryButton
import java.util.concurrent.Executors
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import dev.sshkeymanager.android.biometric.FingerprintException
import dev.sshkeymanager.android.biometric.PromptException
import dev.sshkeymanager.android.biometric.PromptText
import kotlinx.coroutines.launch

/**
 * How this user confirms giving the vault to a new computer: with the
 * fingerprint, if fingerprint unlock is on (`withFingerprint` shows the
 * prompt with `text` and hands the key Keystore released to `use`), or the
 * master password.
 */
class GiveConfirm(
    val fingerprint: Boolean,
    val withFingerprint: suspend (text: PromptText, use: (slotId: String, key: ByteArray) -> Unit) -> Unit,
)

/**
 * Adding this phone to the user's devices: the first screen of a phone
 * without a vault, or (`again`) for a phone with the vault that isn't one of
 * them any more, which `onLeave` leaves. `debugCard` is the debug build's
 * test vault. With `give`, the other way round: setting up a new computer,
 * which gets this phone's vault; `onGiven` names it, and its device key,
 * once it has.
 */
@Composable
fun PairingFlow(
    viewModel: PairingViewModel,
    debugCard: (@Composable () -> Unit)?,
    again: Boolean = false,
    onLeave: (() -> Unit)? = null,
    give: GiveConfirm? = null,
    onGiven: (computer: String, key: String) -> Unit = { _, _ -> },
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    BackHandler(enabled = state !is PairingState.Intro || onLeave != null) {
        if (state is PairingState.Intro) onLeave?.invoke() else viewModel.cancel()
    }
    val finish: () -> Unit = {
        viewModel.done()
        onLeave?.invoke()
    }
    Scaffold(snackbarHost = { AppSnackbarHost() }, containerColor = MaterialTheme.colorScheme.background) { padding ->
        ScreenColumn(Modifier.padding(padding), spacing = 20) {
            when (val current = state) {
                PairingState.Intro ->
                    if (give != null) {
                        GiveIntro(onScan = viewModel::scan, onLeave = onLeave)
                    } else {
                        Intro(again, onScan = viewModel::scan, onLeave = onLeave, debugCard = debugCard)
                    }
                is PairingState.Scanning -> Scanner(current.wrong, onCode = viewModel::onScanned, onCancel = viewModel::cancel)
                is PairingState.Working ->
                    Working(current, giving = give != null, onAnswer = viewModel::codesMatch, onCancel = viewModel::cancel)
                is PairingState.Authorize ->
                    Authorize(current, give ?: GiveConfirm(false) { _, _ -> }, viewModel)
                is PairingState.Given ->
                    Ended(stringResource(R.string.give_done_title, current.computer), ok = true, body = stringResource(R.string.give_done_body)) {
                        viewModel.done()
                        onGiven(current.computer, current.key)
                    }
                is PairingState.ConfirmAdded -> ConfirmAdded(current, onAnswer = viewModel::allowAdded)
                is PairingState.Added -> Ended(stringResource(R.string.pair_added, current.computer), ok = true, onDone = finish)
                is PairingState.Failed -> Failed(current.reason, onRetry = viewModel::scan, onBack = viewModel::done)
                is PairingState.KeyUnreadable -> {
                    Heading(stringResource(R.string.pair_failed_title), stringResource(R.string.devices_key_problem, current.cause))
                    SecondaryButton(stringResource(R.string.action_back), onClick = viewModel::done)
                }
            }
        }
    }
}

@Composable
private fun Intro(again: Boolean, onScan: () -> Unit, onLeave: (() -> Unit)?, debugCard: (@Composable () -> Unit)?) {
    AppTile()
    if (again) {
        Heading(stringResource(R.string.pair_again_title), stringResource(R.string.pair_again_body))
    } else {
        Heading(stringResource(R.string.pair_title), stringResource(R.string.pair_body))
    }
    StepsCard()
    Button(onClick = onScan, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
        Text(stringResource(R.string.pair_scan))
    }
    onLeave?.let { SecondaryButton(stringResource(R.string.action_back), onClick = it) }
    debugCard?.invoke()
}

/** Setting up a new computer: what to do there, then "Scan the code". */
@Composable
private fun GiveIntro(onScan: () -> Unit, onLeave: (() -> Unit)?) {
    AppTile()
    Heading(stringResource(R.string.give_title), stringResource(R.string.give_body))
    StepsCard(listOf(R.string.give_step1, R.string.give_step2, R.string.give_step3))
    Button(onClick = onScan, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
        Text(stringResource(R.string.pair_scan))
    }
    onLeave?.let { SecondaryButton(stringResource(R.string.action_back), onClick = it) }
}

/**
 * "Give your vault to {computer}?": the fingerprint, or the master password,
 * which the core checks; a plain yes doesn't count.
 */
@Composable
private fun Authorize(state: PairingState.Authorize, give: GiveConfirm, viewModel: PairingViewModel) {
    val scope = rememberCoroutineScope()
    var password by remember { mutableStateOf("") }
    var promptFailed by remember { mutableStateOf(false) }
    val prompt = givePromptText(state.computer)
    Heading(stringResource(R.string.give_confirm_title, state.computer), stringResource(R.string.give_confirm_body, state.computer))
    if (state.wrong || promptFailed) {
        Text(
            stringResource(if (state.wrong) R.string.give_confirm_wrong else R.string.give_confirm_prompt_failed),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.error,
            modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
        )
    }
    if (give.fingerprint) {
        Button(
            onClick = {
                promptFailed = false
                scope.launch {
                    try {
                        give.withFingerprint(prompt) { slotId, key -> viewModel.giveWithKey(slotId, key) }
                    } catch (_: PromptException) {
                        promptFailed = true
                    } catch (_: FingerprintException) {
                        promptFailed = true
                    }
                }
            },
            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
        ) { Text(stringResource(R.string.give_confirm_fingerprint)) }
    }
    OutlinedTextField(
        value = password,
        onValueChange = { password = it },
        label = { Text(stringResource(R.string.give_confirm_master)) },
        singleLine = true,
        visualTransformation = PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false),
        modifier = Modifier.fillMaxWidth(),
    )
    OutlinedButton(
        onClick = {
            viewModel.giveWithPassword(password)
            password = ""
        },
        enabled = password.isNotEmpty(),
        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
    ) { Text(stringResource(R.string.give_confirm_with_master)) }
    SecondaryButton(stringResource(R.string.give_confirm_dont), onClick = viewModel::cancel)
}

@Composable
private fun StepsCard(steps: List<Int> = listOf(R.string.pair_step1, R.string.pair_step2, R.string.pair_step3)) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text(
                text = stringResource(R.string.pair_steps_title),
                style = MaterialTheme.typography.titleMedium,
                modifier = Modifier.semantics { heading() },
            )
            steps.forEachIndexed { index, step ->
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        text = "${index + 1}.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Text(text = stringResource(step), style = MaterialTheme.typography.bodyMedium)
                }
            }
        }
    }
}

/** The camera, once the user allowed it (and, on Android 17, the local network). */
@Composable
private fun Scanner(wrong: WrongCode?, onCode: (String) -> Unit, onCancel: () -> Unit) {
    val context = LocalContext.current
    val needed = remember { neededPermissions() }
    var granted by remember {
        mutableStateOf(needed.all { ContextCompat.checkSelfPermission(context, it) == PackageManager.PERMISSION_GRANTED })
    }
    var denied by remember { mutableStateOf(false) }
    val request =
        rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { results ->
            granted = needed.all { results[it] == true || ContextCompat.checkSelfPermission(context, it) == PackageManager.PERMISSION_GRANTED }
            denied = !granted
        }
    LaunchedEffect(Unit) { if (!granted) request.launch(needed.toTypedArray()) }
    // Back from the app's settings, where the user may have allowed it.
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    DisposableEffect(lifecycle) {
        val observer =
            LifecycleEventObserver { _, event ->
                if (event == Lifecycle.Event.ON_RESUME) {
                    val now = needed.all { ContextCompat.checkSelfPermission(context, it) == PackageManager.PERMISSION_GRANTED }
                    if (now) denied = false
                    granted = now
                }
            }
        lifecycle.addObserver(observer)
        onDispose { lifecycle.removeObserver(observer) }
    }

    Heading(stringResource(R.string.scan_title), stringResource(R.string.scan_hint))
    when {
        !DeviceIdentity.hasCamera(context) -> Text(stringResource(R.string.scan_no_camera), style = MaterialTheme.typography.bodyMedium)
        granted -> CameraPreview(onCode)
        denied -> {
            Text(stringResource(R.string.scan_denied), style = MaterialTheme.typography.bodyMedium)
            SecondaryButton(stringResource(R.string.scan_settings), onClick = {
                context.startActivity(
                    Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", context.packageName, null)),
                )
            })
        }
        else -> Text(stringResource(R.string.scan_permission), style = MaterialTheme.typography.bodyMedium)
    }
    if (wrong != null) {
        Text(
            text =
                stringResource(
                    when (wrong) {
                        WrongCode.NEWER -> R.string.scan_newer
                        WrongCode.ADD_CODE -> R.string.scan_add_code
                        WrongCode.JOIN_CODE -> R.string.scan_join_code
                        WrongCode.NOT_A_CODE -> R.string.scan_not_code
                    },
                ),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.error,
            modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
        )
    }
    SecondaryButton(stringResource(R.string.action_cancel), onClick = onCancel)
}

/** The camera, and every code it sees, to [onCode] on the main thread. */
@Composable
private fun CameraPreview(onCode: (String) -> Unit) {
    val context = LocalContext.current
    val lifecycle = LocalLifecycleOwner.current
    val description = stringResource(R.string.scan_camera)
    val controller = remember { LifecycleCameraController(context) }
    DisposableEffect(lifecycle) {
        val analysis = Executors.newSingleThreadExecutor()
        val main = ContextCompat.getMainExecutor(context)
        controller.setImageAnalysisAnalyzer(analysis, QrAnalyzer { text -> main.execute { onCode(text) } })
        controller.bindToLifecycle(lifecycle)
        onDispose {
            controller.clearImageAnalysisAnalyzer()
            controller.unbind()
            analysis.shutdown()
        }
    }
    AndroidView(
        factory = { PreviewView(it).apply { this.controller = controller } },
        modifier =
            Modifier
                .fillMaxWidth()
                .aspectRatio(1f)
                .clip(RoundedCornerShape(24.dp))
                .semantics { contentDescription = description },
    )
}

/** What the phone asks for before it scans: the camera, and the local network from Android 17. */
private fun neededPermissions(): List<String> =
    buildList {
        add(Manifest.permission.CAMERA)
        if (Build.VERSION.SDK_INT >= ANDROID_17) add(ACCESS_LOCAL_NETWORK)
    }

private const val ANDROID_17 = 37
private const val ACCESS_LOCAL_NETWORK = "android.permission.ACCESS_LOCAL_NETWORK"

@Composable
private fun Working(state: PairingState.Working, giving: Boolean, onAnswer: (Boolean) -> Unit, onCancel: () -> Unit) {
    val computer = state.computer
    when (val step = state.step) {
        Step.Connecting -> Progress(stringResource(R.string.pair_connecting))
        is Step.Compare -> {
            Heading(
                stringResource(R.string.pair_compare_title),
                if (computer != null) stringResource(R.string.pair_compare, computer) else stringResource(R.string.pair_compare_unnamed),
            )
            Code(step.code)
            Button(
                onClick = { onAnswer(true) },
                enabled = !state.answered,
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
            ) { Text(stringResource(R.string.pair_matches)) }
            SecondaryButton(stringResource(R.string.pair_differs), onClick = { onAnswer(false) }, enabled = !state.answered)
            return
        }
        is Step.Waiting -> {
            Code(step.code)
            Progress(stringResource(R.string.pair_waiting, computer.orEmpty()))
        }
        Step.Approving ->
            Progress(
                if (giving) stringResource(R.string.give_checking) else stringResource(R.string.pair_approving, computer.orEmpty()),
            )
        // Shown as its own screen (PairingState.Authorize).
        is Step.Authorize -> Progress(stringResource(R.string.give_checking))
        is Step.Transfer -> {
            val percent = if (step.total == 0uL) 0 else (step.done * 100uL / step.total).toInt()
            Text(
                stringResource(if (giving) R.string.give_transfer else R.string.pair_transfer, percent),
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
            )
            LinearProgressIndicator(progress = { percent / 100f }, modifier = Modifier.fillMaxWidth())
        }
    }
    SecondaryButton(stringResource(R.string.action_cancel), onClick = onCancel)
}

@Composable
private fun Progress(text: String) {
    Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
        CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
        Text(
            text = text,
            style = MaterialTheme.typography.bodyMedium,
            modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
        )
    }
}

/** The six digits, in two groups, read out one by one. */
@Composable
private fun Code(code: String) {
    val spoken = code.toList().joinToString(" ")
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Text(
            text = code.chunked(3).joinToString(" "),
            fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.SemiBold,
            fontSize = 36.sp,
            letterSpacing = 4.sp,
            modifier =
                Modifier
                    .padding(vertical = 20.dp)
                    .fillMaxWidth()
                    .semantics { contentDescription = spoken },
            textAlign = androidx.compose.ui.text.style.TextAlign.Center,
        )
    }
}

@Composable
private fun ConfirmAdded(state: PairingState.ConfirmAdded, onAnswer: (Boolean) -> Unit) {
    Heading(stringResource(R.string.pair_confirm_title, state.computer), stringResource(R.string.pair_confirm_body, state.computer))
    Code(state.code)
    Button(onClick = { onAnswer(true) }, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
        Text(stringResource(R.string.pair_confirm_add))
    }
    SecondaryButton(stringResource(R.string.pair_confirm_dont), onClick = { onAnswer(false) })
}

@Composable
private fun Failed(reason: Failure, onRetry: () -> Unit, onBack: () -> Unit) {
    Heading(stringResource(R.string.pair_failed_title), stringResource(failureText(reason)))
    Button(onClick = onRetry, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
        Text(stringResource(R.string.pair_scan_again))
    }
    SecondaryButton(stringResource(R.string.action_back), onClick = onBack)
}

@Composable
private fun Ended(text: String, ok: Boolean, body: String? = null, onDone: () -> Unit) {
    if (body != null) Heading(text, body) else Heading(text)
    if (ok) {
        Button(onClick = onDone, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
            Text(stringResource(R.string.pair_done))
        }
    }
}

/** What the fingerprint prompt says when it confirms giving the vault to `computer`. */
@Composable
private fun givePromptText(computer: String) =
    PromptText(
        title = stringResource(R.string.give_prompt_title, computer),
        subtitle = null,
        cancel = stringResource(R.string.give_prompt_cancel),
    )

/** What to tell the user about why adding the phone didn't go through. */
@StringRes
fun failureText(reason: Failure): Int =
    when (reason) {
        Failure.CODE_CLOSED -> R.string.pair_failure_code_closed
        Failure.NOT_REACHED -> R.string.pair_failure_not_reached
        Failure.WRONG_COMPUTER -> R.string.pair_failure_wrong_computer
        Failure.BUSY -> R.string.pair_failure_busy
        Failure.DECLINED -> R.string.pair_failure_declined
        Failure.PEER_DECLINED -> R.string.pair_failure_peer_declined
        Failure.CANCELLED -> R.string.pair_failure_cancelled
        Failure.PEER_LEFT -> R.string.pair_failure_peer_left
        Failure.TIMED_OUT -> R.string.pair_failure_timed_out
        Failure.VAULT_LOCKED -> R.string.pair_failure_vault_locked
        Failure.VERSION, Failure.UNSUPPORTED -> R.string.pair_failure_version
        Failure.BROKEN -> R.string.pair_failure_broken
        Failure.NOT_SAVED -> R.string.pair_failure_not_saved
        Failure.OTHER_VAULT -> R.string.pair_failure_other_vault
        Failure.NOT_OWN -> R.string.pair_failure_not_own
        Failure.JOIN_CODE -> R.string.pair_failure_join_code
        Failure.ADD_CODE -> R.string.scan_add_code
    }
