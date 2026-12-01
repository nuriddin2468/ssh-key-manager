package dev.sshkeymanager.android.autofill

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import dev.sshkeymanager.android.R
import dev.sshkeymanager.android.core.AppTrust
import dev.sshkeymanager.android.core.EntryKind
import dev.sshkeymanager.android.core.FillCheck
import dev.sshkeymanager.android.core.FillOffer
import dev.sshkeymanager.android.core.FillRefusal
import dev.sshkeymanager.android.core.FillRequester
import dev.sshkeymanager.android.core.FillTarget
import dev.sshkeymanager.android.core.Login
import dev.sshkeymanager.android.core.ErrorCode
import dev.sshkeymanager.android.ui.coreCode
import dev.sshkeymanager.android.vault.VaultSession
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/** What the fields are in, as the user is told. */
sealed interface Where {
    /** A web page in a browser on the allowlist. */
    data class Page(val host: String) : Where

    /** A browser that didn't say which page. */
    data class Browser(val name: String) : Where

    /** Another app: its name (as it calls itself) and its package. */
    data class App(val label: String, val packageName: String) : Where
}

/** Where the fill stands. */
sealed interface FillStep {
    data object Working : FillStep

    /** The user picks a login: those that fit first, then every login, filtered by `query`. */
    data class Pick(
        val where: Where,
        val suggested: List<FillOffer>,
        val logins: List<Login>,
        val query: String = "",
    ) : FillStep {
        private val ids = suggested.map { it.id }.toSet()

        /** The logins the search shows: those that fit aren't repeated. */
        val shown: List<Login>
            get() {
                val words = query.trim().lowercase()
                val all = if (words.isEmpty()) logins.filter { it.id !in ids } else logins
                return if (words.isEmpty()) all else all.filter { it.matches(words) }
            }

        /** The suggestions the search shows. */
        val shownSuggested: List<FillOffer>
            get() = if (query.isBlank()) suggested else emptyList()
    }

    /** Ask before filling: the first fill of a login into an app, or another site's login; `back` is the list it was picked from. */
    data class Confirm(val where: Where, val loginId: String, val title: String, val ask: Ask, val back: Pick?) : FillStep

    /** Never filled here, whatever the user says; `reason` says why. */
    data class Refused(val where: Where, val reason: FillRefusal) : FillStep

    /** Something went wrong; `message` says what. */
    data class Failed(val message: Int) : FillStep
}

sealed interface Ask {
    data object App : Ask

    /** `savedFor`: the host or address the login is saved for; empty if none. */
    data class Site(val savedFor: String) : Ask

    /**
     * A login that would fill without asking, from a suggestion this app
     * didn't just offer (picked again, or sent again by the app that got
     * it): the user says yes first, so nothing is filled unseen.
     */
    data object Again : Ask
}

/** The picked login's values, once, for the activity to put in a dataset. */
class Filled(val title: String, val username: String, val password: String?) {
    override fun toString() = "Filled(title=$title)"
}

/**
 * Filling one login into another app: after the vault is open, finds the
 * logins that fit ([AutofillBridge.matches]), lets the user pick one when
 * it isn't clear which, asks when the core says to, and hands the one
 * login's values to the activity ([filled]). Every step asks the core again
 * with the app's certificates as the system reports them then
 * ([requesterOf]).
 */
class FillViewModel(
    private val session: VaultSession,
    private val autofill: AutofillBridge,
    /** What the suggestion was: unlock, one login, or search. */
    private val mode: FillLaunch.Mode,
    /** The login of a [FillLaunch.Mode.LOGIN] suggestion. */
    private val loginId: String?,
    /** The fields have a password field: the password crosses only then. */
    private val withPassword: Boolean,
    /**
     * The suggestion was offered just now and opened for the first time
     * (its ticket, [LaunchTickets]); otherwise even a login that fills
     * without asking asks.
     */
    private val fresh: Boolean,
    private val requesterOf: () -> FillRequester,
    /** The name an installed app shows, or `null`. */
    private val labelOf: (String) -> String?,
) : ViewModel() {
    private val state = MutableStateFlow<FillStep>(FillStep.Working)
    val step: StateFlow<FillStep> = state.asStateFlow()

    private val values = Channel<Filled>(Channel.CONFLATED)

    /** The values to fill, once the user picked and allowed a login. */
    val filled = values.receiveAsFlow()

    private var where: Where? = null
    private var work: Job? = null

    /** The vault is open: what fits, and what to do with it. */
    fun start() =
        launchStep {
            val requester = requesterOf()
            val matches = session.read { autofill.matches(requester) }
            val where = where(matches.target).also { where = it }
            val target = matches.target
            val refused = (target as? FillTarget.App)?.trust?.let(::refusalOf)
            if (refused != null) {
                state.value = FillStep.Refused(where, refused)
                return@launchStep
            }
            val offers = matches.offers
            when (mode) {
                FillLaunch.Mode.LOGIN -> pickNow(loginId ?: return@launchStep fail(R.string.autofill_gone))
                FillLaunch.Mode.UNLOCK ->
                    if (offers.size == 1) pickNow(offers.single().id) else showPicker(where, offers)
                FillLaunch.Mode.SEARCH -> showPicker(where, offers)
            }
        }

    /** The vault locked: start over once it opens again. */
    fun reset() {
        work?.cancel()
        where = null
        state.value = FillStep.Working
    }

    fun search(query: String) = state.update { if (it is FillStep.Pick) it.copy(query = query) else it }

    fun pick(id: String) = launchStep { pickNow(id) }

    /** The user said yes to [FillStep.Confirm]. */
    fun confirm() {
        val confirm = state.value as? FillStep.Confirm ?: return
        launchStep { fill(confirm.loginId, confirm.title, confirmed = true) }
    }

    /** The user said no: back to the list they picked from; `false` when there is none, and the fill ends. */
    fun decline(): Boolean {
        val back = (state.value as? FillStep.Confirm)?.back ?: return false
        state.value = back
        return true
    }

    private suspend fun showPicker(where: Where, offers: List<FillOffer>) {
        val logins = session.read { logins() }.filter { it.kind == EntryKind.LOGIN && !it.inTrash }
        state.value = FillStep.Pick(where, offers, logins)
    }

    private suspend fun pickNow(id: String) {
        val where = where ?: return
        val back = state.value as? FillStep.Pick
        state.value = FillStep.Working
        val requester = requesterOf()
        val check = session.read { autofill.check(requester, id) }
        val title = session.read { login(id).login.title }
        state.value =
            when (check) {
                FillCheck.Allowed ->
                    if (fresh) return fill(id, title, confirmed = false) else FillStep.Confirm(where, id, title, Ask.Again, back)
                FillCheck.AskApp -> FillStep.Confirm(where, id, title, Ask.App, back)
                is FillCheck.AskSite -> FillStep.Confirm(where, id, title, Ask.Site(check.savedFor), back)
                is FillCheck.Refused -> FillStep.Refused(where, check.reason)
            }
    }

    private suspend fun fill(id: String, title: String, confirmed: Boolean) {
        state.value = FillStep.Working
        // The app's certificates as the system reports them now, checked again.
        val requester = requesterOf()
        val login = session.read { autofill.fill(requester, id, confirmed, withPassword) }
        values.send(Filled(title, login.username, login.password))
    }

    private fun fail(message: Int) {
        state.value = FillStep.Failed(message)
    }

    private fun where(target: FillTarget): Where =
        when (target) {
            is FillTarget.Page -> Where.Page(target.host)
            is FillTarget.BrowserScreen -> Where.Browser(target.browser)
            is FillTarget.App -> Where.App(labelOf(target.packageName) ?: target.packageName, target.packageName)
        }

    /** Runs `block` alone: a vault that locks meanwhile starts the flow over; other failures show. */
    private fun launchStep(block: suspend () -> Unit) {
        work?.cancel()
        work =
            viewModelScope.launch {
                try {
                    block()
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (error: Exception) {
                    when (error.coreCode) {
                        // The session locked the app; the unlock screen shows.
                        ErrorCode.VAULT_LOCKED -> state.value = FillStep.Working
                        ErrorCode.NOT_FOUND -> fail(R.string.autofill_gone)
                        // The list of allowed apps can't be read: Settings resets it.
                        ErrorCode.PARSE -> fail(R.string.autofill_apps_damaged)
                        else -> fail(R.string.error_other)
                    }
                }
            }
    }

}

/** Why an app this trusted gets nothing, if it doesn't. */
fun refusalOf(trust: AppTrust): FillRefusal? =
    when (trust) {
        AppTrust.NEW, AppTrust.KNOWN -> null
        AppTrust.CHANGED -> FillRefusal.APP_CHANGED
        AppTrust.UNVERIFIED -> FillRefusal.APP_UNVERIFIED
        AppTrust.FAKE_BROWSER -> FillRefusal.FAKE_BROWSER
    }

private fun Login.matches(words: String): Boolean =
    title.lowercase().contains(words) || username.lowercase().contains(words) || url.lowercase().contains(words)
