package dev.sshkeymanager.android.autofill

import android.app.Activity
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.view.View
import android.view.autofill.AutofillManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import dev.sshkeymanager.android.SshkmApplication
import dev.sshkeymanager.android.ui.theme.SshkmTheme

/**
 * What a suggestion opens: unlocks the vault with the lock screen of the
 * app (master password or fingerprint, the same rules), lets the user pick
 * a login, asks when the core says to, and hands Android the one login's
 * values as the suggestion's authentication result.
 *
 * Not exported: only the suggestions' own `PendingIntent`s start it, and
 * each suggestion fills silently once ([LaunchTickets]). Its window is
 * secure, as every window of the app ([SshkmApplication]), and no autofill
 * service sees its fields.
 *
 * It is see-through, over the app that asked, so that app must not be able
 * to draw over its questions and have the user tap *Fill* unknowingly: on
 * Android 12+ other apps' overlays are hidden while it shows; before that, a
 * touch that passed through another app's window is dropped (also in its
 * dialogs, [ObscuredTouchesDropped]). Not both: on Android 12+ the
 * keyboard's window would count as covering it, and taps would be lost.
 */
class AutofillActivity : ComponentActivity() {
    private val graph get() = (application as SshkmApplication).graph

    private val launch: FillLaunch? by lazy { FillLaunch.from(intent) }

    /** The suggestion's ticket was taken now: its first opening (see [LaunchTickets]). */
    private var fresh = false

    private val viewModel: FillViewModel by viewModels {
        val launch = checkNotNull(launch)
        androidx.lifecycle.viewmodel.viewModelFactory {
            addInitializer(FillViewModel::class) {
                FillViewModel(
                    session = graph.session,
                    autofill = graph.autofill,
                    mode = launch.mode,
                    loginId = launch.loginId,
                    withPassword = launch.passwordId != null,
                    fresh = fresh,
                    requesterOf = { Requesters(packageManager).of(launch.packageName, launch.webDomain, launch.webScheme) },
                    labelOf = AppLabels(this@AutofillActivity)::of,
                )
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        val launch = launch
        if (launch == null) {
            cancel()
            return
        }
        // Made again (rotation, or back after the process ended): the view
        // model kept what it knew, or the fill asks.
        if (savedInstanceState == null) fresh = LaunchTickets.take(launch.ticket)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            window.setHideOverlayWindows(true)
        } else {
            window.decorView.filterTouchesWhenObscured = true
        }
        window.decorView.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        setContent {
            SshkmTheme {
                FillApp(graph, viewModel, onFilled = { fill(launch, it) }, onCancel = ::cancel)
            }
        }
    }

    /** Any touch counts as using the app, for locking after a while without use. */
    override fun onUserInteraction() {
        super.onUserInteraction()
        graph.session.touch()
    }

    /** Hands Android the login's values; it puts them in the fields. Returns `false` when there was nothing to put. */
    private fun fill(launch: FillLaunch, filled: Filled): Boolean {
        val dataset = Datasets.filled(this, launch, filled.title, filled.username, filled.password) ?: return false
        setResult(Activity.RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset))
        finish()
        return true
    }

    private fun cancel() {
        setResult(Activity.RESULT_CANCELED)
        finish()
    }
}
