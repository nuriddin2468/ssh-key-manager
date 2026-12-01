package dev.sshkeymanager.android.autofill

import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import androidx.annotation.VisibleForTesting
import dev.sshkeymanager.android.AppGraph
import dev.sshkeymanager.android.SshkmApplication
import dev.sshkeymanager.android.core.CoreException
import dev.sshkeymanager.android.core.ErrorCode
import dev.sshkeymanager.android.vault.VaultState
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Offers the vault's logins in other apps and browsers (step F of
 * `docs/mobile.md`).
 *
 * For a screen with a user name or password field it answers with the
 * logins the core finds for the app or page, each showing its title and
 * user name, and a suggestion to search the vault; with one suggestion to
 * unlock while the vault is locked. No suggestion holds a value: the one
 * picked opens [AutofillActivity], which checks again, asks the user when
 * the core says to, and fills that one login. The app's own screens are
 * never filled, and nothing is saved from other apps.
 */
class VaultAutofillService : AutofillService() {
    private val scope = MainScope()

    override fun onFillRequest(request: FillRequest, cancellationSignal: CancellationSignal, callback: FillCallback) {
        val structure = request.fillContexts.lastOrNull()?.structure
        // Android checks that the structure's activity is the one that asked.
        val packageName = structure?.activityComponent?.packageName
        val form = structure?.let { FormFinder.find(it.formNodes()) }
        if (packageName == null || packageName == this.packageName || form == null) {
            callback.onSuccess(null)
            return
        }
        val job =
            scope.launch {
                val response =
                    try {
                        respond(request, packageName, form)
                    } catch (cancelled: CancellationException) {
                        throw cancelled
                    } catch (_: Exception) {
                        // Nothing to offer; what failed is never logged.
                        null
                    }
                callback.onSuccess(response)
            }
        cancellationSignal.setOnCancelListener { job.cancel() }
    }

    private suspend fun respond(request: FillRequest, packageName: String, form: LoginForm<android.view.autofill.AutofillId>): FillResponse? {
        val app = application as SshkmApplication
        val datasets = Datasets(this, request, form, packageName, inline = inlineSuggestions)
        // A process just started for this request: the vault is locked, and
        // loading the core first would outlast the few seconds Android waits.
        val graph = app.graphIfMade ?: return if (AppGraph.hasVault(app)) datasets.locked() else null
        val session = graph.session
        session.start()
        // The lock job may not have run yet: the vault locks on time here too.
        session.lockIfDue()
        return when (session.vaultState.value) {
            VaultState.Unlocked -> {
                val requester = Requesters(packageManager).of(packageName, form.webDomain, form.webScheme)
                try {
                    datasets.offers(session.read { graph.autofill.matches(requester) })
                } catch (error: CoreException.Failed) {
                    when (error.code) {
                        ErrorCode.VAULT_LOCKED -> datasets.locked()
                        // The list of allowed apps can't be read: say so, Settings resets it.
                        ErrorCode.PARSE -> datasets.attention()
                        else -> throw error
                    }
                }
            }
            is VaultState.Locked -> datasets.locked()
            // No vault yet, or one that can't be read: nothing to offer.
            else -> null
        }
    }

    /** Nothing is saved from other apps: the service asks for no saving. */
    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) = callback.onSuccess()

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    companion object {
        /**
         * Tests turn the keyboard's suggestion strip off: Android then shows
         * the dropdown, which UiAutomator can read, whatever the keyboard.
         */
        @VisibleForTesting @Volatile
        var inlineSuggestions = true
    }
}
