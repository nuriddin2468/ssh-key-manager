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
import java.security.KeyStore
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Where the key that wraps the device key lives: Android Keystore in the app, a stand-in in tests. */
interface WrappingKeys {
    /** The wrapping key, or null when the store certainly has none. Throws when the store fails. */
    fun key(): SecretKey?

    /** A new wrapping key, in place of the old one. */
    fun newKey(): SecretKey
}

/** The wrapping key in Android Keystore (StrongBox when the phone has it), with no user authentication. */
class KeystoreWrappingKeys : WrappingKeys {
    private val keyStore: KeyStore by lazy { KeyStore.getInstance(KEYSTORE).apply { load(null) } }

    // Keystore answers null only for a key it doesn't have; any failure is
    // thrown (`UnrecoverableKeyException`, `KeyStoreException`). Unlike
    // `containsAlias`, which says false for a failure too.
    override fun key(): SecretKey? = keyStore.getKey(ALIAS, null) as SecretKey?

    override fun newKey(): SecretKey {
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

    private companion object {
        const val KEYSTORE = "AndroidKeyStore"
        const val ALIAS = "device-identity"
    }
}

/**
 * This phone's device key (docs/phone-sync.md): made by the core once, kept
 * in `noBackupFilesDir/device/key` wrapped by an AES-256-GCM key in [keys]
 * (Android Keystore). No user authentication guards it: the phone pairs
 * before there is a vault to unlock. It names the phone to the user's
 * computers, as a computer's key in its credential store does.
 *
 * The rules of [load]:
 * - no file: a new key;
 * - the file and its wrapping key: the key in it;
 * - the store fails (busy, or failing for a moment): thrown with its cause,
 *   nothing changed, and the next try reads the same key;
 * - the store has no wrapping key, asked twice a moment apart: the key is gone;
 * - the file is cut short, or isn't what the wrapping key wrapped (a tag that
 *   doesn't match, which no retry changes): the key is gone.
 *
 * A key that is gone is made anew. The old file is kept aside
 * (`key.aside-<time>`), and the old key's public half goes on a list of
 * records to retire ([retiring]) once the phone is one of the user's
 * devices again with its new key: added again from a computer, as the
 * Devices screen offers.
 */
class DeviceIdentity(
    private val folder: File,
    private val keys: WrappingKeys = KeystoreWrappingKeys(),
    private val makeKey: () -> ByteArray = ::newDeviceKey,
    private val pause: (Long) -> Unit = Thread::sleep,
    private val clock: () -> Long = System::currentTimeMillis,
) {
    private val file = File(folder, "key")
    private val publicFile = File(folder, "key.pub")
    private val retireFile = File(folder, "retire")

    /**
     * The device key (64 bytes), made and kept on first use. Call off the
     * main thread. Throws (`GeneralSecurityException`, `IOException`) when
     * it is there but can't be read now.
     */
    @Synchronized
    fun load(): ByteArray {
        if (!file.exists()) return create()
        val stored = file.readBytes()
        val wrapping = keys.key() ?: run {
            pause(RETRY_MS)
            keys.key()
        } ?: return replace()
        if (stored.size <= IV_LENGTH + TAG_BITS / 8) return replace()
        return try {
            unwrap(stored, wrapping)
        } catch (_: AEADBadTagException) {
            replace()
        }
    }

    /** Remembers the public half of the key [load] gave, to retire its record if the key is ever gone. */
    @Synchronized
    fun remember(publicKey: String) {
        if (publicFile.exists() && publicFile.readText() == publicKey) return
        write(publicFile, publicKey.toByteArray())
    }

    /** Device keys this phone had before, by their public halves, whose records are to be retired. */
    @Synchronized
    fun retiring(): List<String> =
        if (retireFile.exists()) retireFile.readLines().map(String::trim).filter(String::isNotEmpty) else emptyList()

    /** Those records are retired. */
    @Synchronized
    fun retired() {
        retireFile.delete()
    }

    /** The key is gone: the old file goes aside, its record onto the list to retire, and a new key comes. */
    private fun replace(): ByteArray {
        if (!file.renameTo(File(folder, "key.aside-${clock()}"))) throw IOException("could not keep the old device key aside")
        if (publicFile.exists()) {
            val old = publicFile.readText().trim()
            if (old.isNotEmpty()) write(retireFile, (retiring() + old).joinToString("\n", postfix = "\n").toByteArray())
            publicFile.delete()
        }
        return create()
    }

    private fun create(): ByteArray {
        val key = makeKey()
        write(file, wrap(key))
        return key
    }

    /** Writes `bytes` in full, on disk, before they take the old file's place. */
    private fun write(target: File, bytes: ByteArray) {
        folder.mkdirs()
        val tmp = File(folder, "${target.name}.tmp")
        FileOutputStream(tmp).use { out ->
            out.write(bytes)
            out.fd.sync()
        }
        if (!tmp.renameTo(target)) {
            tmp.delete()
            throw IOException("could not keep ${target.name}")
        }
    }

    private fun wrap(key: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, keys.newKey())
        return cipher.iv + cipher.doFinal(key)
    }

    private fun unwrap(stored: ByteArray, key: SecretKey): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, stored, 0, IV_LENGTH))
        return cipher.doFinal(stored, IV_LENGTH, stored.size - IV_LENGTH)
    }

    companion object {
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val IV_LENGTH = 12
        private const val TAG_BITS = 128

        /** How long before asking the store again for a wrapping key it said it hasn't. */
        private const val RETRY_MS = 300L

        /** The phone's own name, as its user set it in the system settings, else its model. */
        fun phoneName(context: Context): String =
            Settings.Global.getString(context.contentResolver, Settings.Global.DEVICE_NAME)?.takeIf { it.isNotBlank() }
                ?: Build.MODEL

        /** Whether the phone has a camera to scan with. */
        fun hasCamera(context: Context): Boolean = context.packageManager.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY)
    }
}
