package dev.sshkeymanager.android.device

import java.io.File
import java.io.IOException
import java.nio.file.Files
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** What [StartOver.finish] deletes and what it leaves, also when it is cut short. */
class StartOverTest {
    private val root: File = Files.createTempDirectory("app").toFile()
    private val vault = File(root, "vault")
    private val device = File(root, "device")
    private val hosts = File(root, "hosts")

    private var keysForgotten = 0
    private var sshKeyForgotten = 0
    private var settingsForgotten = 0

    /** Keystore, which may fail. */
    private var keystore: () -> Unit = {}

    private val startOver =
        StartOver(
            root,
            vault,
            device,
            hosts,
            forgetKeys = {
                keystore()
                keysForgotten++
            },
            forgetSshKey = {
                keystore()
                sshKeyForgotten++
            },
            forgetSettings = { settingsForgotten++ },
        )

    @After fun clean() {
        root.deleteRecursively()
    }

    private fun put(path: String, text: String = "x") = File(root, path).apply { parentFile?.mkdirs() }.writeText(text)

    private fun files() = root.walkTopDown().filter { it.isFile }.map { it.relativeTo(root).path }.toSortedSet().toList()

    /** A phone with a vault that synced. */
    private fun phone() {
        listOf("vault.kdbx", "vault.keys", "backups/vault.kdbx.1.bak").forEach { put("vault/$it") }
        listOf("key", "key.aside-1", "sync/ab.json", "sync-history/1.json").forEach { put("device/$it") }
        put("device/key.pub", "current")
        put("device/retire", "before\n")
        put("hosts/1/config")
        put("hosts.damaged/1/config")
        put("other/kept")
    }

    /** As the core does it. */
    private fun begin() = assertTrue(vault.renameTo(startOver.aside))

    @Test
    fun `without a start over nothing goes`() {
        phone()
        val before = files()
        startOver.finish()
        assertEquals(before, files())
        assertEquals(0, keysForgotten + sshKeyForgotten + settingsForgotten)
    }

    @Test
    fun `a start over takes the vault, the device key, the sync state, the servers and the keys`() {
        phone()
        begin()
        startOver.finish()
        assertEquals(listOf("device/retire", "other/kept"), files())
        assertEquals(1 to 1, keysForgotten to settingsForgotten)
        // The old record goes once a computer added the phone again.
        assertEquals(listOf("before", "current"), DeviceIdentity(device).retiring())
        // Once: the next start leaves what came since.
        put("device/key", "new")
        put("vault/vault.kdbx", "new")
        startOver.finish()
        assertEquals(listOf("device/key", "device/retire", "other/kept", "vault/vault.kdbx"), files())
        assertEquals(1 to 1, keysForgotten to settingsForgotten)
    }

    @Test
    fun `without Keystore the rest goes, and the old SSH key is known until it does`() {
        phone()
        begin()
        keystore = { error("busy") }
        startOver.finish()
        assertEquals(listOf("device/retire", "other/kept", "ssh-key.old"), files())
        assertEquals(listOf("before", "current"), DeviceIdentity(device).retiring())
        assertEquals(1, settingsForgotten)

        // The phone was added again meanwhile: only that key goes, as the
        // others may be the new vault's.
        listOf("vault/vault.kdbx", "device/key", "hosts/1/config").forEach { put(it, "new") }
        startOver.finish()
        assertTrue(startOver.oldSshKey.isThere())
        keystore = {}
        startOver.finish()
        assertEquals(listOf("device/key", "device/retire", "hosts/1/config", "other/kept", "vault/vault.kdbx"), files())
        assertEquals(0 to 1, keysForgotten to sshKeyForgotten)
        // A new one since is left alone.
        startOver.finish()
        assertEquals(1, sshKeyForgotten)
    }

    @Test
    fun `an old SSH key that couldn't be noted is known all the same`() {
        phone()
        begin()
        // Nothing can be written, as on a full disk.
        put("ssh-key.old.tmp/in the way")
        keystore = { error("busy") }
        assertTrue(startOver.oldSshKey.isThere())
        startOver.finish()
        assertTrue(startOver.oldSshKey.isThere())
        // A new one can't take its place before it is noted.
        assertThrows(IOException::class.java) { startOver.oldSshKey.note() }

        File(root, "ssh-key.old.tmp").deleteRecursively()
        startOver.oldSshKey.note()
        assertTrue(startOver.oldSshKey.isThere())
        startOver.oldSshKey.gone()
        assertFalse(startOver.oldSshKey.isThere())
        // At the next start the new key stays, as do the new vault's others.
        keystore = {}
        put("vault/vault.kdbx", "new")
        startOver.finish()
        assertFalse(startOver.oldSshKey.isThere())
        assertEquals(0 to 0, keysForgotten to sshKeyForgotten)
        assertEquals("new", File(vault, "vault.kdbx").readText())
    }

    @Test
    fun `one cut short goes on at the next start`() {
        phone()
        begin()
        // Whatever had gone by then: the note of the SSH key, the device key.
        put("ssh-key.old", "")
        put("vault.deleting/ssh-key.noted", "")
        put("vault.deleting/retire", "before\ncurrent")
        device.deleteRecursively()
        startOver.finish()
        assertEquals(listOf("device/retire", "other/kept"), files())
        assertEquals(listOf("before", "current"), DeviceIdentity(device).retiring())
        assertEquals(1 to 1, keysForgotten to settingsForgotten)
    }

    @Test
    fun `a vault made since stays, with its device key and servers`() {
        phone()
        begin()
        listOf("vault/vault.kdbx", "device/key", "hosts/1/config").forEach { put(it, "new") }
        val before = files().filterNot { it.startsWith("vault.deleting") }
        startOver.finish()
        assertEquals(before, files())
        // The SSH key is the one it had: nothing deleted it yet.
        assertEquals(listOf(0, 1, 0), listOf(keysForgotten, sshKeyForgotten, settingsForgotten))
    }

    @Test
    fun `what is left of a finished one goes without the rest`() {
        phone()
        put("vault.deleted/vault.kdbx")
        val before = files() - "vault.deleted/vault.kdbx"
        startOver.finish()
        assertEquals(before, files())
        assertEquals(0, keysForgotten + settingsForgotten)
    }
}
