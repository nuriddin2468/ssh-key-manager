package dev.sshkeymanager.android.vault

import dev.sshkeymanager.android.core.DeviceUnlockKey
import dev.sshkeymanager.android.core.EnvSection
import dev.sshkeymanager.android.core.EnvironmentDetail
import dev.sshkeymanager.android.core.Login
import dev.sshkeymanager.android.core.LoginDetail
import dev.sshkeymanager.android.core.LoginInput
import dev.sshkeymanager.android.core.OtpCode
import dev.sshkeymanager.android.core.PhoneVault
import dev.sshkeymanager.android.core.ProjectLabel
import dev.sshkeymanager.android.core.ReceivedVault
import dev.sshkeymanager.android.core.ServerLogin
import dev.sshkeymanager.android.core.VaultInfo

/**
 * What the app asks of the vault in the Rust core (`PhoneVault` in
 * `crates/sshkm-mobile`); tests stand in for it. Every call may throw
 * `CoreException`, and the slow ones (unlocking, saving) run off the main
 * thread ([VaultSession]).
 *
 * Secrets cross one at a time: [password] and [envValue] when the user asks
 * to see or copy one, [otpCode] for the code on screen, the fingerprint
 * slot's key once when it is made ([enableDeviceUnlock]) and when it opens
 * the vault.
 */
interface VaultBridge {
    fun info(): VaultInfo

    fun setMasterPassword(master: String)

    /** What the vault that came holds, while it waits for this phone's master password. */
    fun received(): ReceivedVault?

    /** Throws away the vault that came: it was only ever in memory. */
    fun discardReceived()

    fun unlock(master: String)

    /** Opens the vault with its recovery key; `newMaster` is this phone's master password from then on. */
    fun recover(recoveryKey: String, newMaster: String)

    fun unlockWithDevice(slotId: String, key: ByteArray)

    fun lock()

    fun isUnlocked(): Boolean

    fun enableDeviceUnlock(): DeviceUnlockKey

    fun disableDeviceUnlock(slotId: String)

    fun logins(): List<Login>

    fun login(id: String): LoginDetail

    fun projects(): List<ProjectLabel>

    fun password(id: String): String

    fun otpCode(id: String): OtpCode

    fun addLogin(input: LoginInput): String

    /**
     * Changes the entry the user saw as `seen`; a `CONFLICT`, and nothing
     * changes, if it isn't so any more: a sync may have changed it.
     * `restore` moves it out of the recycle bin too.
     */
    fun updateLogin(seen: LoginDetail, input: LoginInput, restore: Boolean = false)

    fun trashLogin(id: String)

    fun restoreLogin(id: String)

    /** The environments, grouped as computers group them; read only on the phone. */
    fun environments(): List<EnvSection>

    /** An environment's variables, without their values. */
    fun environment(id: String): EnvironmentDetail

    /** One variable's value, a shared one's resolved. */
    fun envValue(id: String, name: String): String

    /** The vault's login for a server (a `Host` name), without its secrets. */
    fun serverLogin(alias: String): ServerLogin?
}

/** The Rust core's vault, through the bindings UniFFI writes. */
class RustVaultBridge(private val vault: PhoneVault) : VaultBridge {
    override fun info() = vault.info()

    override fun setMasterPassword(master: String) = vault.setMasterPassword(master)

    override fun received() = vault.received()

    override fun discardReceived() = vault.discardReceived()

    override fun unlock(master: String) = vault.unlock(master)

    override fun recover(recoveryKey: String, newMaster: String) = vault.recover(recoveryKey, newMaster)

    override fun unlockWithDevice(slotId: String, key: ByteArray) = vault.unlockWithDevice(slotId, key)

    override fun lock() = vault.lock()

    override fun isUnlocked() = vault.isUnlocked()

    override fun enableDeviceUnlock() = vault.enableDeviceUnlock()

    override fun disableDeviceUnlock(slotId: String) = vault.disableDeviceUnlock(slotId)

    override fun logins() = vault.logins()

    override fun login(id: String) = vault.login(id)

    override fun projects() = vault.projects()

    override fun password(id: String) = vault.password(id)

    override fun otpCode(id: String) = vault.otpCode(id)

    override fun addLogin(input: LoginInput) = vault.addLogin(input)

    override fun updateLogin(seen: LoginDetail, input: LoginInput, restore: Boolean) =
        vault.updateSeenLogin(seen.login.id, seen, input, restore)

    override fun trashLogin(id: String) = vault.trashLogin(id)

    override fun restoreLogin(id: String) = vault.restoreLogin(id)

    override fun environments() = vault.environments()

    override fun environment(id: String) = vault.environment(id)

    override fun envValue(id: String, name: String) = vault.envValue(id, name)

    override fun serverLogin(alias: String) = vault.serverLogin(alias)
}
