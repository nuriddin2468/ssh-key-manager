package dev.sshkeymanager.android

import android.system.Os
import androidx.test.ext.junit.runners.AndroidJUnit4
import dev.sshkeymanager.android.core.CoreException
import dev.sshkeymanager.android.core.ErrorCode
import dev.sshkeymanager.android.core.sshRoute
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/** The hosts the phone carries, in the core, on the device. */
@RunWith(AndroidJUnit4::class)
class HostStoreBridgeTest {
    @get:Rule val fresh = FreshApp()

    private val store get() = fresh.app.graph.hostStore
    private val folder get() = AppGraph.hostsFolder(fresh.app)

    @Test
    fun nothingIsCarriedAtFirst() {
        val carried = store.read()
        assertEquals("", carried.config)
        assertEquals("", carried.knownHosts)
        assertFalse(folder.exists())
    }

    @Test
    fun theDebugBuildCarriesMadeUpHostsOnce() {
        store.seedTestHosts()
        val carried = store.read()
        assertTrue(carried.config.contains("Host web-1"))
        assertEquals(2, carried.knownHosts.lines().count(String::isNotBlank))
        assertEquals(listOf("bastion", "db-staging"), sshRoute(carried.config, "db-staging").map { it.alias })
        try {
            store.seedTestHosts()
            fail("carried hosts were replaced")
        } catch (error: CoreException.Failed) {
            assertEquals(ErrorCode.ALREADY_EXISTS, error.code)
        }
    }

    @Test
    fun aTrustedServerKeyIsAddedOnceAndKeptPrivate() {
        val line = "[10.0.2.2]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILNpUlCmc71TvkrCE07soVdo7+tyEZwe3P1W0f4j58mS"
        assertTrue(store.addKnownHost(line))
        assertFalse(store.addKnownHost(line))
        assertEquals("$line\n", store.read().knownHosts)

        val generation = File(folder, File(folder, "current").readText().trim())
        assertEquals(0b111_000_000, mode(folder))
        assertEquals(0b111_000_000, mode(generation))
        for (file in listOf(File(folder, "current"), File(generation, "config"), File(generation, "known_hosts"))) {
            assertEquals(file.path, 0b110_000_000, mode(file))
        }
    }

    @Test
    fun aLineThatIsNotOneServerKeyIsRefused() {
        try {
            store.addKnownHost("@cert-authority *.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILNpUlCmc71TvkrCE07soVdo7+tyEZwe3P1W0f4j58mS")
            fail("a certificate authority was trusted")
        } catch (error: CoreException.Failed) {
            assertEquals(ErrorCode.INVALID_INPUT, error.code)
        }
        assertEquals("", store.read().knownHosts)
    }

    @Test
    fun aDamagedStoreStartsAgainEmptyAfterAReset() {
        store.seedTestHosts()
        File(folder, "current").writeText("9\n")
        try {
            store.read()
            fail("a damaged store was read")
        } catch (error: CoreException.Failed) {
            assertEquals(ErrorCode.NOT_FOUND, error.code)
        }
        store.reset()
        assertEquals("", store.read().config)
        assertTrue(File(folder.parentFile, "hosts.damaged/current").exists())
    }

    /** The permission bits of a file or folder. */
    private fun mode(file: File) = Os.stat(file.path).st_mode and 0b111_111_111
}
