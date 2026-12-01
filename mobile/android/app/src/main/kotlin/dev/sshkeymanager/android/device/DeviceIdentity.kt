package dev.sshkeymanager.android.device

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import dev.sshkeymanager.android.core.newDeviceKey
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.KeyStore
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * This phone's device key (docs/phone-sync.md): made by the core once, kept
 * in `noBackupFilesDir/device/key` wrapped by an AES-256-GCM key in Android
 * Keystore (StrongBox when the phone has it). No user authentication guards
 * it: the phone pairs before there is a vault to unlock. It names the phone
 * to the user's computers, as a computer's key in its credential store does.
 *
 * Only a key that is truly gone is made anew: no file yet, Keystore without
 * the wrapping key (the app's data was partly cleared), or a file the key
 * doesn't decrypt. The phone is then a new device to the user's computers,
 * and the Devices screen offers to add it again from one of them. Any other
 * failure (Keystore busy or failing for a moment, the file unreadable) is
 * thrown with its cause, and the next try reads the same key.
 */
class DeviceIdentity(private val folder: File) {
    private val file = File(folder, "key")
    private val keyStore: KeyStore by lazy { KeyStore.getInstance(KEYSTORE).apply { load(null) } }

    /**
     * The device key (64 bytes), made and kept on first use. Call off the
     * main thread. Throws (`GeneralSecurityException`, `IOException`) when
     * it is there but can't be read now.
     */
    @Synchronized
    fun load(): ByteArray {
        if (!file.exists()) return create()
        val stored = file.readBytes()
        // The wrapping key is gone, or the file is cut short or isn't what it
        // wrapped: the key can't be had back.
        if (!keyStore.containsAlias(ALIAS) || stored.size <= IV_LENGTH + TAG_BITS / 8) return create()
        return try {
            unwrap(stored)
        } catch (_: AEADBadTagException) {
            create()
        }
    }

    private fun create(): ByteArray {
        val key = newDeviceKey()
        keep(wrap(key))
        return key
    }

    /** Writes the wrapped key in full, on disk, before it takes the old one's place. */
    private fun keep(wrapped: ByteArray) {
        folder.mkdirs()
        val tmp = File(folder, "key.tmp")
        FileOutputStream(tmp).use { out ->
            out.write(wrapped)
            out.fd.sync()
        }
        if (!tmp.renameTo(file)) {
            tmp.delete()
            throw IOException("could not keep the device key")
        }
    }

    private fun wrap(key: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, newWrappingKey())
        return cipher.iv + cipher.doFinal(key)
    }

    private fun unwrap(stored: ByteArray): ByteArray {
        val key = keyStore.getKey(ALIAS, null) as? SecretKey ?: throw GeneralSecurityException("no wrapping key")
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, stored, 0, IV_LENGTH))
        return cipher.doFinal(stored, IV_LENGTH, stored.size - IV_LENGTH)
    }

    private fun newWrappingKey(): SecretKey {
        keyStore.deleteEntry(ALIAS)
        fun spec(strongBox: Boolean) =
            KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .apply { if (strongBox) setIsStrongBoxBacked(true) }
                .build()
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
        return try {
            generator.init(spec(strongBox = true))
            generator.generateKey()
        } catch (_: StrongBoxUnavailableException) {
            generator.init(spec(strongBox = false))
            generator.generateKey()
        }
    }

    companion object {
        private const val KEYSTORE = "AndroidKeyStore"
        private const val ALIAS = "device-identity"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val IV_LENGTH = 12
        private const val TAG_BITS = 128

        /** The phone's own name, as its user set it in the system settings, else its model. */
        fun phoneName(context: Context): String =
            Settings.Global.getString(context.contentResolver, Settings.Global.DEVICE_NAME)?.takeIf { it.isNotBlank() }
                ?: Build.MODEL

        /** Whether the phone has a camera to scan with. */
        fun hasCamera(context: Context): Boolean = context.packageManager.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY)
    }
}
