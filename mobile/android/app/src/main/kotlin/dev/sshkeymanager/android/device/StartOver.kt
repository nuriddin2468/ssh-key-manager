package dev.sshkeymanager.android.device

import dev.sshkeymanager.android.terminal.KeystorePhoneKeys
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.security.KeyStore

/**
 * Whether the phone's SSH key in Keystore is from before the user started
 * over: it signs nothing then, and the next one made takes its place.
 */
class OldSshKey(
    /** While it is there, the key is the old one. */
    private val marker: File,
    /** The vault's folder that is to go ([StartOver.aside]). */
    private val aside: File,
) {
    /** In [aside]: [marker] was written for this start over. */
    private val noted = File(aside, "ssh-key.noted")

    /** Also until it could be noted, as on a full disk. */
    fun isThere() = marker.exists() || (aside.exists() && !noted.exists())

    /** Notes it once for a start over: by the next start the phone may have a new one. */
    fun note() {
        if (!aside.exists() || noted.exists()) return
        write(marker, "")
        write(noted, "")
    }

    /** The key is gone, or another has its name. */
    fun gone() {
        marker.delete()
    }
}

/**
 * "Start over on this phone": the core moves the vault's folder to [aside]
 * in one step (`PhoneDevice.startOver`), and the app starts again. [finish]
 * then deletes the rest before anything reads it: an interrupted start over
 * leaves either the vault as it was or one that goes at the next start.
 *
 * What goes: the vault with its key slots and backups, the device key, what
 * sync keeps with its history, the servers the phone carries, and the app's
 * keys in Keystore, the phone's SSH key among them. The app's settings stay.
 * The old device key's public half stays too, on the list of records to
 * retire ([DeviceIdentity.retiring]): once a computer added the phone again,
 * its old record goes.
 *
 * Keystore may fail for a moment. The rest goes all the same, and the phone's
 * SSH key is known for the old one ([oldSshKey]) until it is deleted: nothing
 * signs with it, whatever vault the phone has by then.
 *
 * A vault made since is never touched: what a failure left is then deleted
 * without the rest.
 */
class StartOver(
    /** Holds the folders; on the same drive as each of them. */
    private val root: File,
    private val vault: File,
    private val device: File,
    private val hosts: File,
    /** Deletes every key the app has in Keystore; throws when it can't. */
    private val forgetKeys: () -> Unit,
    /** Deletes the phone's SSH key alone; throws when it can't. */
    private val forgetSshKey: () -> Unit,
    /** Forgets what the settings say of the vault. */
    private val forgetSettings: () -> Unit,
) {
    /** Where the vault's folder goes; while it is there, the rest is to be deleted. */
    val aside = File(root, "vault.deleting")

    /** [aside], once the rest is deleted. */
    private val done = File(root, "vault.deleted")

    val oldSshKey = OldSshKey(File(root, "ssh-key.old"), aside)

    /** Finishes a start over, if one was begun. What can't be deleted now is tried again at the next start. */
    fun finish() {
        if (aside.exists() && runCatching(::end).isFailure) return
        if (done.exists()) done.deleteRecursively()
        if (oldSshKey.isThere() && runCatching(forgetSshKey).isSuccess) oldSshKey.gone()
    }

    private fun end() {
        oldSshKey.note()
        if (!File(vault, "vault.kdbx").exists()) forget()
        done.deleteRecursively()
        if (!aside.renameTo(done)) throw IOException("could not move ${aside.name}")
    }

    private fun forget() {
        val former = File(aside, "retire")
        if (!former.exists()) {
            write(former, DeviceIdentity(device).former().joinToString("\n"))
        }
        // The store moves one it can't read next to it.
        listOf(device, hosts, File(root, "${hosts.name}.damaged")).forEach { folder ->
            if (!folder.deleteRecursively()) throw IOException("could not delete ${folder.name}")
        }
        // What stays in Keystore wrapped only what is deleted; the SSH key
        // has its own note.
        runCatching(forgetKeys)
        forgetSettings()
        DeviceIdentity(device).retire(former.readLines().filter(String::isNotEmpty))
    }

    companion object {
        /** Every key the app has in Keystore: the phone's SSH key, fingerprint unlock's and the device key's wrapping keys. */
        fun forgetKeystore() {
            val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            // One that can't be deleted doesn't keep the others.
            val failed = store.aliases().toList().mapNotNull { runCatching { store.deleteEntry(it) }.exceptionOrNull() }
            failed.firstOrNull()?.let { throw it }
        }

        /** The phone's SSH key alone: the others may be a new vault's by now. */
        fun forgetSshKey() {
            val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            store.deleteEntry(KeystorePhoneKeys.ALIAS)
            check(store.getCertificate(KeystorePhoneKeys.ALIAS) == null) { "the old SSH key stays" }
        }
    }
}

/** Writes `text` in full, on disk, before `file` has its name. */
private fun write(file: File, text: String) {
    val tmp = File(file.parentFile, "${file.name}.tmp")
    FileOutputStream(tmp).use { out ->
        out.write(text.toByteArray())
        out.fd.sync()
    }
    if (!tmp.renameTo(file)) throw IOException("could not write ${file.name}")
}
