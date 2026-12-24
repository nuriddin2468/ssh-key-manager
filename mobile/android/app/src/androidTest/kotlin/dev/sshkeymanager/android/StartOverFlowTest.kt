package dev.sshkeymanager.android

import android.app.KeyguardManager
import androidx.test.ext.junit.runners.AndroidJUnit4
import dev.sshkeymanager.android.core.Authorization
import dev.sshkeymanager.android.core.CoreException
import dev.sshkeymanager.android.core.ErrorCode
import dev.sshkeymanager.android.core.VaultStatus
import dev.sshkeymanager.android.device.DeviceIdentity
import dev.sshkeymanager.android.terminal.PhoneKeyState
import java.io.File
import java.security.KeyStore
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Starting over with the app's own parts: the core, Keystore and the
 * settings. The app isn't started again here, a new [AppGraph] stands for
 * it, as the test runs in the same process.
 */
@RunWith(AndroidJUnit4::class)
class StartOverFlowTest {
    @get:Rule val fresh = FreshApp()

    private val app get() = fresh.app
    private val aside get() = File(app.noBackupFilesDir, "vault.deleting")
    private val device get() = AppGraph.deviceFolder(app)
    private val settings get() = app.getSharedPreferences("vault", 0)

    private fun aliases() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.aliases().toList()

    @Before
    fun aVault() {
        listOf(aside, device).forEach { it.deleteRecursively() }
        app.graph.phoneVault.receiveTestVault(app.cacheDir.path)
        app.graph.phoneVault.setMasterPassword(MASTER)
    }

    @After
    fun clean() {
        listOf(aside, device, AppGraph.vaultFolder(app)).forEach { it.deleteRecursively() }
        settings.edit().clear().commit()
    }

    @Test
    fun theVaultTheKeysAndTheServersGoAndTheSettingsStay() {
        val before = app.graph
        val key = before.device.key()
        assertTrue(aliases().isNotEmpty())
        val secured = app.getSystemService(KeyguardManager::class.java).isDeviceSecure
        if (secured) assertTrue(before.phoneKeys.create() is PhoneKeyState.Ready)
        File(AppGraph.hostsFolder(app), "1").apply { mkdirs() }.resolve("config").writeText("Host web")
        settings.edit().putString("device_name", "Pixel").putBoolean("device_offer", true).commit()
        before.userNames.set("web", "deploy")
        // Never synced: all of it is only here.
        assertTrue(before.device.startOverAhead().onlyHere.any { it.title == "GitHub" })

        // Not without the right yes.
        try {
            before.device.startOver(aside.path, Authorization.MasterPassword("not it"))
            fail("a wrong password started over")
        } catch (error: CoreException.Failed) {
            assertEquals(ErrorCode.WRONG_PASSPHRASE, error.code)
        }
        assertTrue(before.phoneVault.isUnlocked())
        assertFalse(aside.exists())

        before.device.startOver(aside.path, Authorization.MasterPassword(MASTER))
        assertFalse(before.phoneVault.isUnlocked())
        assertTrue(File(aside, "vault.kdbx").isFile)

        val after = AppGraph(app)
        app.graph = after
        assertEquals(VaultStatus.MISSING, after.phoneVault.info().status)
        listOf(aside, AppGraph.vaultFolder(app), AppGraph.hostsFolder(app), File(app.noBackupFilesDir, "vault.deleted")).forEach {
            assertFalse("${it.name} is still there", it.walk().any(File::isFile))
        }
        assertEquals(emptyList<String>(), aliases())
        assertEquals("Pixel", settings.getString("device_name", null))
        assertFalse(settings.contains("device_offer"))
        assertEquals(null, after.userNames.get("web"))
        // A new device to the others, which knows the record it leaves behind.
        assertEquals(listOf(key), DeviceIdentity(device).retiring())
        assertNotEquals(key, after.device.key())
        if (secured) assertEquals(PhoneKeyState.NotMade, after.phoneKeys.state())
    }

    @Test
    fun aVaultReceivedSinceIsLeftAloneByWhatIsLeft() {
        val before = app.graph
        before.device.startOver(aside.path, Authorization.MasterPassword(MASTER))
        // The app was stopped, and what was to go is still there.
        before.phoneVault.receiveTestVault(app.cacheDir.path)
        before.phoneVault.setMasterPassword("another one")
        val key = before.device.key()

        val after = AppGraph(app)
        app.graph = after
        assertFalse(aside.exists())
        assertEquals(key, after.device.key())
        after.phoneVault.unlock("another one")
        assertTrue(after.phoneVault.logins().isNotEmpty())
    }

    private companion object {
        const val MASTER = "violet-harbor-lantern-42"
    }
}
