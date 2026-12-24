package dev.sshkeymanager.android.device

import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.security.KeyStore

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
    /** Forgets what the settings say of the vault. */
    private val forgetSettings: () -> Unit,
) {
    /** Where the vault's folder goes; while it is there, the rest is to be deleted. */
    val aside = File(root, "vault.deleting")

    /** [aside], once the rest is deleted. */
    private val done = File(root, "vault.deleted")

    /** Finishes a start over, if one was begun. What can't be deleted now is tried again at the next start. */
    fun finish() {
        if (aside.exists()) {
            if (!File(vault, "vault.kdbx").exists() && runCatching(::forget).isFailure) return
            done.deleteRecursively()
            aside.renameTo(done)
        }
        if (done.exists()) done.deleteRecursively()
    }

    private fun forget() {
        val former = File(aside, "retire")
        if (!former.exists()) {
            val keys = DeviceIdentity(device).former()
            val tmp = File(aside, "retire.tmp")
            FileOutputStream(tmp).use { out ->
                out.write(keys.joinToString("\n").toByteArray())
                out.fd.sync()
            }
            if (!tmp.renameTo(former)) throw IOException("could not keep the old device key's name")
        }
        // The store moves one it can't read next to it.
        listOf(device, hosts, File(root, "${hosts.name}.damaged")).forEach { folder ->
            if (!folder.deleteRecursively()) throw IOException("could not delete ${folder.name}")
        }
        forgetKeys()
        forgetSettings()
        DeviceIdentity(device).retire(former.readLines().filter(String::isNotEmpty))
    }

    companion object {
        /** Every key the app has in Keystore: the phone's SSH key, fingerprint unlock's and the device key's wrapping keys. */
        fun forgetKeystore() {
            val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            store.aliases().toList().forEach(store::deleteEntry)
        }
    }
}
