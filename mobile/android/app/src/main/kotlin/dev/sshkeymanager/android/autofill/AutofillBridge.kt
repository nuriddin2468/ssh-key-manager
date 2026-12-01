package dev.sshkeymanager.android.autofill

import dev.sshkeymanager.android.core.AllowedApp
import dev.sshkeymanager.android.core.FillCheck
import dev.sshkeymanager.android.core.FillMatches
import dev.sshkeymanager.android.core.FillRequester
import dev.sshkeymanager.android.core.FillValues
import dev.sshkeymanager.android.core.PhoneVault

/**
 * What autofill asks of the vault in the core (`vault/autofill` in
 * `crates/sshkm-mobile`); tests stand in for it. Run through
 * `VaultSession.read`, on the vault's thread. Every call needs the vault
 * open and may throw `CoreException`.
 *
 * One login's values cross at a time ([fill]), after the user picked it.
 */
interface AutofillBridge {
    fun matches(requester: FillRequester): FillMatches

    fun check(requester: FillRequester, id: String): FillCheck

    fun fill(requester: FillRequester, id: String, confirmed: Boolean, withPassword: Boolean): FillValues

    fun apps(): List<AllowedApp>

    fun forgetApp(packageName: String)

    /** Starts the list of allowed apps over when it can't be read. */
    fun resetApps()
}

class RustAutofillBridge(private val vault: PhoneVault) : AutofillBridge {
    override fun matches(requester: FillRequester) = vault.autofillMatches(requester)

    override fun check(requester: FillRequester, id: String) = vault.autofillCheck(requester, id)

    override fun fill(requester: FillRequester, id: String, confirmed: Boolean, withPassword: Boolean) =
        vault.autofillFill(requester, id, confirmed, withPassword)

    override fun apps() = vault.autofillApps()

    override fun forgetApp(packageName: String) = vault.autofillForgetApp(packageName)

    override fun resetApps() = vault.autofillResetApps()
}
