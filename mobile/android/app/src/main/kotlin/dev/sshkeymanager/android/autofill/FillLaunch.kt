package dev.sshkeymanager.android.autofill

import android.content.Context
import android.content.Intent
import android.os.Build
import android.view.autofill.AutofillId

/**
 * What a suggestion opens [AutofillActivity] for. It travels in the
 * suggestion's own immutable `PendingIntent`, which only this app makes, to
 * an activity no other app may start; the requesting app's certificates are
 * read again from the system when the activity runs.
 */
data class FillLaunch(
    val mode: Mode,
    /** The login the suggestion shows ([Mode.LOGIN]). */
    val loginId: String?,
    val packageName: String,
    val webDomain: String?,
    val webScheme: String?,
    val usernameId: AutofillId?,
    val passwordId: AutofillId?,
    /** This suggestion's single-use ticket ([LaunchTickets]). */
    val ticket: String?,
) {
    enum class Mode {
        /** The vault was locked: unlock, then fill the login that fits, or let the user pick. */
        UNLOCK,

        /** A login the dropdown showed. */
        LOGIN,

        /** Search the vault for a login. */
        SEARCH,
    }

    fun intent(context: Context): Intent =
        Intent(context, AutofillActivity::class.java)
            .putExtra(MODE, mode.name)
            .putExtra(LOGIN, loginId)
            .putExtra(PACKAGE, packageName)
            .putExtra(DOMAIN, webDomain)
            .putExtra(SCHEME, webScheme)
            .putExtra(USERNAME, usernameId)
            .putExtra(PASSWORD, passwordId)
            .putExtra(TICKET, ticket)

    companion object {
        private const val MODE = "mode"
        private const val LOGIN = "login"
        private const val PACKAGE = "package"
        private const val DOMAIN = "domain"
        private const val SCHEME = "scheme"
        private const val USERNAME = "username"
        private const val PASSWORD = "password"
        private const val TICKET = "ticket"

        /** The launch an intent carries, or `null` if it carries none. */
        fun from(intent: Intent): FillLaunch? {
            val mode = intent.getStringExtra(MODE)?.let { name -> Mode.entries.firstOrNull { it.name == name } } ?: return null
            val packageName = intent.getStringExtra(PACKAGE) ?: return null
            val username = intent.autofillId(USERNAME)
            val password = intent.autofillId(PASSWORD)
            if (username == null && password == null) return null
            return FillLaunch(
                mode = mode,
                loginId = intent.getStringExtra(LOGIN),
                packageName = packageName,
                webDomain = intent.getStringExtra(DOMAIN),
                webScheme = intent.getStringExtra(SCHEME),
                usernameId = username,
                passwordId = password,
                ticket = intent.getStringExtra(TICKET),
            )
        }

        private fun Intent.autofillId(name: String): AutofillId? =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                getParcelableExtra(name, AutofillId::class.java)
            } else {
                @Suppress("DEPRECATION")
                getParcelableExtra(name)
            }
    }
}
