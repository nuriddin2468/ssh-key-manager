package dev.sshkeymanager.android.terminal

import android.app.KeyguardManager
import android.content.Context
import android.content.pm.PackageManager
import android.hardware.biometrics.BiometricManager
import android.os.Build
import android.provider.Settings
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import dev.sshkeymanager.android.biometric.KeyGoneException
import dev.sshkeymanager.android.biometric.KeyInvalidatedException
import dev.sshkeymanager.android.core.sshKeyFingerprint
import dev.sshkeymanager.android.core.sshPublicKeyFromSpki
import dev.sshkeymanager.android.device.OldSshKey
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/** Whether the phone has its SSH key, or why it can't have one now. */
sealed interface PhoneKeyState {
    /** The key, as a line for `authorized_keys`, and its `SHA256:…` fingerprint. */
    data class Ready(val publicKey: String, val fingerprint: String) : PhoneKeyState

    /** Not made yet: the first connection makes it. */
    data object NotMade : PhoneKeyState

    /** No screen lock: Keystore makes no key that needs one. */
    data object NoScreenLock : PhoneKeyState

    /** Android 10 without a fingerprint: the key there needs one for every use. */
    data object NoFingerprint : PhoneKeyState

    /** Keystore dropped the key (the screen lock was turned off): a new one has to go on the servers again. */
    data object Invalidated : PhoneKeyState
}

/** The phone's own SSH key in Keystore; tests stand in for it. */
interface PhoneKeys {
    fun state(): PhoneKeyState

    /** Makes the key if there is none and the phone can; the state after. */
    fun create(): PhoneKeyState

    /**
     * A `SHA256withECDSA` signature with the key, still locked: it signs once
     * the user confirms with the fingerprint or the screen lock
     * ([KeyPrompter]). Throws [KeyInvalidatedException] or [KeyGoneException].
     */
    fun signature(): Signature

    /** Drops the key, to make a new one after Keystore invalidated it. */
    fun delete()
}

/**
 * The phone's SSH key: P-256 in Android Keystore (StrongBox when the phone
 * has it), never exportable, made on first use. Every signature needs the
 * user: the fingerprint or the screen lock on Android 11 and newer, the
 * fingerprint on Android 10 (whose prompt can't take the screen lock with a
 * key). A new fingerprint doesn't invalidate it, as it is on servers
 * already; removing the screen lock does (Keystore's rule).
 *
 * A key from before the user started over on this phone ([old]) that Keystore
 * couldn't delete counts as gone, and a new one takes its place.
 */
class KeystorePhoneKeys(private val context: Context, private val old: OldSshKey) : PhoneKeys {
    private val keyStore: KeyStore by lazy { KeyStore.getInstance(KEYSTORE).apply { load(null) } }

    override fun state(): PhoneKeyState {
        if (old.isThere()) return unavailable() ?: PhoneKeyState.NotMade
        val certificate = keyStore.getCertificate(ALIAS) ?: return unavailable() ?: PhoneKeyState.NotMade
        return try {
            // Keystore tells an invalidated key only when an operation
            // starts. Ending it at once, unauthorized, frees the operation
            // slot (StrongBox has few) instead of leaving it to the
            // collector.
            signature().let { runCatching { it.sign() } }
            val line = sshPublicKeyFromSpki(certificate.publicKey.encoded, comment())
            PhoneKeyState.Ready(line, sshKeyFingerprint(line))
        } catch (_: KeyInvalidatedException) {
            PhoneKeyState.Invalidated
        }
    }

    override fun create(): PhoneKeyState {
        if (!old.isThere() && keyStore.containsAlias(ALIAS)) return state()
        unavailable()?.let { return it }
        // Before the new one is made, or it would be taken for the old one.
        old.note()
        try {
            generate(strongBox = context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE))
        } catch (_: StrongBoxUnavailableException) {
            // The feature is there but this key doesn't fit it.
            generate(strongBox = false)
        }
        old.gone()
        return state()
    }

    override fun signature(): Signature {
        if (old.isThere()) throw KeyGoneException(ALIAS)
        val key = keyStore.getKey(ALIAS, null) as? PrivateKey ?: throw KeyGoneException(ALIAS)
        return try {
            Signature.getInstance(SIGNATURE).apply { initSign(key) }
        } catch (error: KeyPermanentlyInvalidatedException) {
            throw KeyInvalidatedException(error)
        }
    }

    override fun delete() {
        if (keyStore.containsAlias(ALIAS)) keyStore.deleteEntry(ALIAS)
        old.gone()
    }

    /** Why no key can be made now, if so. */
    private fun unavailable(): PhoneKeyState? {
        val keyguard = context.getSystemService(KeyguardManager::class.java)
        if (keyguard?.isDeviceSecure != true) return PhoneKeyState.NoScreenLock
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            @Suppress("DEPRECATION")
            val enrolled = context.getSystemService(BiometricManager::class.java)?.canAuthenticate()
            if (enrolled != BiometricManager.BIOMETRIC_SUCCESS) return PhoneKeyState.NoFingerprint
        }
        return null
    }

    private fun generate(strongBox: Boolean) {
        val spec =
            KeyGenParameterSpec
                .Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setUserAuthenticationRequired(true)
                .apply {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                        // Every signature, with the fingerprint or the screen lock.
                        setUserAuthenticationParameters(
                            0,
                            KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL,
                        )
                    } else {
                        @Suppress("DEPRECATION")
                        setUserAuthenticationValidityDurationSeconds(-1)
                    }
                }.setInvalidatedByBiometricEnrollment(false)
                .setIsStrongBoxBacked(strongBox)
                .build()
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KEYSTORE).apply { initialize(spec) }.generateKeyPair()
    }

    /** What `authorized_keys` shows for the key: the phone's name. */
    private fun comment(): String {
        val name =
            Settings.Global
                .getString(context.contentResolver, Settings.Global.DEVICE_NAME)
                ?.takeIf { it.isNotBlank() } ?: Build.MODEL
        return "$name (SSH Key Manager)".filter { it >= ' ' }
    }

    companion object {
        const val KEYSTORE = "AndroidKeyStore"
        const val ALIAS = "ssh-phone-key"
        private const val SIGNATURE = "SHA256withECDSA"
    }
}
