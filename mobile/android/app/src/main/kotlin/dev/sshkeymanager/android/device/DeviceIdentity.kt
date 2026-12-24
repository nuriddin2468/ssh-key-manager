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

/** Where the keys that wrap the device key live: Android Keystore in the app, a stand-in in tests. */
interface WrappingKeys {
    /** The wrapping key named `alias`, or null when the store says it has none. Throws when the store fails. */
    fun key(alias: String): SecretKey?

    /** A new wrapping key named `alias`. Others stay: a key file kept aside stays unwrappable. */
    fun newKey(alias: String): SecretKey
}

/**
 * The wrapping keys in Android Keystore (StrongBox when the phone has it),
 * with no user authentication.
 *
 * Android 12's Keystore (keystore2) answers `getKey` with null only for a
 * key it doesn't have, and throws for a failure (`UnrecoverableKeyException`,
 * `KeyStoreException`); `containsAlias` says false for a failure too, so it
 * isn't asked. Android 10 and 11's (keystore1) may answer null when its
 * service fails as well: [DeviceIdentity] asks twice, and never deletes a
 * wrapping key, so a file it kept aside after such a null stays unwrappable.
 */
class KeystoreWrappingKeys : WrappingKeys {
    private val keyStore: KeyStore by lazy { KeyStore.getInstance(KEYSTORE).apply { load(null) } }

    override fun key(alias: String): SecretKey? = keyStore.getKey(alias, null) as SecretKey?

    override fun newKey(alias: String): SecretKey {
        fun spec(strongBox: Boolean) =
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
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
    }
}

/**
 * This phone's device key (docs/phone-sync.md): made by the core once, kept
 * in `noBackupFilesDir/device/key` wrapped by an AES-256-GCM key in [keys]
 * (Android Keystore). No user authentication guards it: the phone pairs
 * before there is a vault to unlock. It names the phone to the user's
 * computers, as a computer's key in its credential store does.
 *
 * Each wrapping key has an alias of its own, named in the key file with what
 * it wrapped (a file from before names none: `device-identity`), so the two
 * never disagree, and no wrapping key is deleted.
 *
 * The rules of [load]:
 * - no file: a new key;
 * - the file and its wrapping key: the key in it;
 * - the store fails (busy, or failing for a moment): thrown with its cause,
 *   nothing changed, and the next try reads the same key;
 * - the store has no wrapping key by the file's alias, asked twice a moment
 *   apart: the key is gone;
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
        val stored = Stored.read(file.readBytes()) ?: return replace()
        val wrapping = keys.key(stored.alias) ?: run {
            pause(RETRY_MS)
            keys.key(stored.alias)
        } ?: return replace()
        if (stored.wrapped.size <= IV_LENGTH + TAG_BITS / 8) return replace()
        return try {
            unwrap(stored.wrapped, wrapping)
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

    /** The records of `keys` are retired, or need not be: they leave the list. */
    @Synchronized
    fun retired(keys: Collection<String>) {
        val left = retiring().filter { it !in keys }
        if (left.isEmpty()) {
            retireFile.delete()
        } else {
            write(retireFile, left.joinToString("\n", postfix = "\n").toByteArray())
        }
    }

    /** The device keys whose records are to be retired once this one is gone, itself among them. */
    @Synchronized
    fun former(): List<String> {
        val current = if (publicFile.exists()) publicFile.readText().trim() else ""
        return (retiring() + current).filter(String::isNotEmpty).distinct()
    }

    /** Puts `keys`, device keys this phone had before, on the list of [retiring]. */
    @Synchronized
    fun retire(keys: List<String>) {
        if (keys.isNotEmpty()) write(retireFile, keys.joinToString("\n", postfix = "\n").toByteArray())
    }

    /** The key is gone: the old file goes aside, its record onto the list to retire, and a new key comes. */
    private fun replace(): ByteArray {
        if (!file.renameTo(File(folder, "key.aside-${clock()}"))) throw IOException("could not keep the old device key aside")
        retire(former())
        publicFile.delete()
        return create()
    }

    private fun create(): ByteArray {
        val key = makeKey()
        val alias = "$ALIAS_PREFIX-${clock()}"
        write(file, Stored(alias, wrap(key, keys.newKey(alias))).bytes())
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

    private fun wrap(key: ByteArray, wrapping: SecretKey): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, wrapping)
        return cipher.iv + cipher.doFinal(key)
    }

    /**
     * The key file: `SKD2`, the wrapping key's alias (a byte of length, then
     * UTF-8), then the IV and what AES-GCM wrapped. A file of before is the
     * IV and the wrapped key only, under [ALIAS_PREFIX].
     */
    private class Stored(val alias: String, val wrapped: ByteArray) {
        fun bytes(): ByteArray {
            val name = alias.toByteArray(Charsets.UTF_8)
            return MAGIC + byteArrayOf(name.size.toByte()) + name + wrapped
        }

        companion object {
            private val MAGIC = "SKD2".toByteArray(Charsets.US_ASCII)

            /** What `bytes` hold; null for a file cut short. */
            fun read(bytes: ByteArray): Stored? {
                if (bytes.size < MAGIC.size || !bytes.copyOfRange(0, MAGIC.size).contentEquals(MAGIC)) {
                    return Stored(ALIAS_PREFIX, bytes)
                }
                val length = bytes.getOrNull(MAGIC.size)?.toInt()?.and(0xff) ?: return null
                val start = MAGIC.size + 1
                if (length == 0 || bytes.size < start + length) return null
                val alias = String(bytes, start, length, Charsets.UTF_8)
                return Stored(alias, bytes.copyOfRange(start + length, bytes.size))
            }
        }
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

        /** The wrapping keys' aliases: this, then when each was made. */
        private const val ALIAS_PREFIX = "device-identity"

        /** The phone's own name, as its user set it in the system settings, else its model. */
        fun phoneName(context: Context): String =
            Settings.Global.getString(context.contentResolver, Settings.Global.DEVICE_NAME)?.takeIf { it.isNotBlank() }
                ?: Build.MODEL

        /** Whether the phone has a camera to scan with. */
        fun hasCamera(context: Context): Boolean = context.packageManager.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY)
    }
}
