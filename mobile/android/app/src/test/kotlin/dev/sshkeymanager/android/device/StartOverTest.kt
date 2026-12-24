package dev.sshkeymanager.android.device

import java.io.File
import java.nio.file.Files
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** What [StartOver.finish] deletes and what it leaves, also when it is cut short. */
class StartOverTest {
    private val root: File = Files.createTempDirectory("app").toFile()
    private val vault = File(root, "vault")
    private val device = File(root, "device")
    private val hosts = File(root, "hosts")

    private var keysForgotten = 0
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
        assertEquals(0, keysForgotten + settingsForgotten)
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
    fun `one that Keystore cut short goes on at the next start`() {
        phone()
        begin()
        keystore = { error("busy") }
        startOver.finish()
        assertTrue(startOver.aside.exists())
        assertFalse(File(device, "key").exists())
        assertEquals(0 to 0, keysForgotten to settingsForgotten)

        keystore = {}
        startOver.finish()
        assertEquals(listOf("device/retire", "other/kept"), files())
        assertEquals(listOf("before", "current"), DeviceIdentity(device).retiring())
        assertEquals(1 to 1, keysForgotten to settingsForgotten)
    }

    @Test
    fun `a vault made since stays, with its device key and servers`() {
        phone()
        begin()
        keystore = { error("busy") }
        startOver.finish()
        keystore = {}
        listOf("vault/vault.kdbx", "device/key", "hosts/1/config").forEach { put(it, "new") }
        startOver.finish()
        assertEquals(listOf("device/key", "hosts/1/config", "other/kept", "vault/vault.kdbx"), files())
        assertEquals(0 to 0, keysForgotten to settingsForgotten)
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
