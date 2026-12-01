package dev.sshkeymanager.android.device

import java.io.File
import java.nio.file.Files
import java.security.KeyStoreException
import java.util.ArrayDeque
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** One test per rule of [DeviceIdentity.load], over a stand-in for Keystore. */
class DeviceIdentityTest {
    private val folder: File = Files.createTempDirectory("device").toFile()

    @After fun clean() {
        folder.deleteRecursively()
    }

    /** A key store, which answers as told when told (a key, none, or a failure), else as it holds. */
    private class Store : WrappingKeys {
        val held = mutableMapOf<String, SecretKey>()
        val answers = ArrayDeque<() -> SecretKey?>()
        var made = 0

        override fun key(alias: String): SecretKey? {
            val answer = answers.pollFirst() ?: return held[alias]
            return answer()
        }

        override fun newKey(alias: String): SecretKey {
            made++
            return aes().also { held[alias] = it }
        }
    }

    private var next = 0

    private fun identity(store: Store) =
        DeviceIdentity(
            folder,
            keys = store,
            makeKey = { ByteArray(64) { (it + next).toByte() }.also { next++ } },
            pause = {},
            clock = { 1_000L + next },
        )

    private fun aside() = folder.listFiles { file -> file.name.startsWith("key.aside-") }.orEmpty().toList()

    @Test
    fun `no file makes a new key, kept, and the same one next time`() {
        val store = Store()
        val first = identity(store).load()
        assertEquals(1, store.made)
        assertArrayEquals(first, identity(store).load())
        assertEquals(1, store.made)
    }

    @Test
    fun `the store failing for a moment is thrown, and changes nothing`() {
        val store = Store()
        val key = identity(store).load()
        val stored = File(folder, "key").readBytes()
        store.answers.add { throw KeyStoreException("keystore is busy") }
        assertThrows(KeyStoreException::class.java) { identity(store).load() }
        assertArrayEquals(stored, File(folder, "key").readBytes())
        assertEquals(1, store.made)
        assertTrue(aside().isEmpty())
        // The next try reads the same key.
        assertArrayEquals(key, identity(store).load())
    }

    @Test
    fun `a wrapping key missing once but there on the retry is used`() {
        val store = Store()
        val key = identity(store).load()
        store.answers.add { null }
        assertArrayEquals(key, identity(store).load())
        assertEquals(1, store.made)
    }

    @Test
    fun `a wrapping key missing twice is gone, so a new key, the old file kept aside and its record to retire`() {
        val store = Store()
        val identity = identity(store)
        val old = identity.load()
        identity.remember("old-public-key")
        store.answers.add { null }
        store.answers.add { null }
        val new = identity.load()
        assertFalse(old.contentEquals(new))
        assertEquals(2, store.made)
        assertEquals(1, aside().size)
        assertEquals(listOf("old-public-key"), identity.retiring())
    }

    @Test
    fun `a file the wrapping key doesn't decrypt is gone, kept aside`() {
        val store = Store()
        val old = identity(store).load()
        // Another wrapping key than the one that wrapped the file.
        store.held.replaceAll { _, _ -> aes() }
        val new = identity(store).load()
        assertFalse(old.contentEquals(new))
        assertEquals(1, aside().size)
    }

    @Test
    fun `a file cut short is gone, kept aside`() {
        val store = Store()
        identity(store).load()
        File(folder, "key").writeBytes(ByteArray(10))
        identity(store).load()
        assertEquals(1, aside().size)
        assertEquals(10L, aside().single().length())
    }

    @Test
    fun `a key judged gone on a failing store's word stays in its file kept aside`() {
        val store = Store()
        val old = identity(store).load()
        // Android 10 and 11's Keystore may say "none" when its service fails.
        store.answers.add { null }
        store.answers.add { null }
        identity(store).load()
        // The old wrapping key was never deleted: the file kept aside still
        // unwraps, once the store answers again.
        val keptAside = aside().single()
        File(folder, "key").delete()
        keptAside.renameTo(File(folder, "key"))
        assertArrayEquals(old, identity(store).load())
        assertEquals(2, store.held.size)
    }

    @Test
    fun `a file from before wrapping keys had aliases of their own still loads`() {
        val store = Store()
        val legacy = store.newKey("device-identity")
        val key = ByteArray(64) { it.toByte() }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, legacy) }
        folder.mkdirs()
        File(folder, "key").writeBytes(cipher.iv + cipher.doFinal(key))
        assertArrayEquals(key, identity(store).load())
    }

    @Test
    fun `only the records retired leave the list`() {
        val store = Store()
        val identity = identity(store)
        identity.load()
        identity.remember("first")
        store.answers.add { null }
        store.answers.add { null }
        identity.load()
        identity.remember("second")
        store.answers.add { null }
        store.answers.add { null }
        identity.load()
        assertEquals(listOf("first", "second"), identity.retiring())
        identity.retired(listOf("first"))
        assertEquals(listOf("second"), identity.retiring())
        identity.retired(listOf("second"))
        assertTrue(identity.retiring().isEmpty())
    }

    @Test
    fun `the public half is written once`() {
        val identity = identity(Store())
        identity.remember("abc")
        val written = File(folder, "key.pub").lastModified()
        identity.remember("abc")
        assertEquals(written, File(folder, "key.pub").lastModified())
        assertEquals("abc", File(folder, "key.pub").readText())
    }
}

private fun aes(): SecretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
