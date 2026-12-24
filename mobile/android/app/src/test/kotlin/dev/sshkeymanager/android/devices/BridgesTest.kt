package dev.sshkeymanager.android.devices

import dev.sshkeymanager.android.core.FoundService
import dev.sshkeymanager.android.device.DeviceIdentity
import dev.sshkeymanager.android.pairing.RustPairing
import dev.sshkeymanager.android.terminal.FakeKeys
import java.io.File
import java.nio.file.Files
import java.security.KeyStoreException
import org.junit.Assert.assertTrue
import org.junit.Test

/** The core's bridges when this phone's device key can't be read now. */
class BridgesTest {
    private val unreadable = { throw KeyStoreException("keystore is busy") }

    private val names =
        object : DeviceNames {
            override var deviceName: String? = null
        }

    @Test
    fun `stopping, cancelling and recognising throw nothing without a device`() {
        val folder = Files.createTempDirectory("device").toFile()
        try {
            val sync = RustSync(unreadable, { null }, names, DeviceIdentity(folder), FakeKeys(), File(folder, "aside"), startAgain = {})
            sync.stopListening()
            sync.cancel()
            assertTrue(sync.recognize(listOf(FoundService("x", listOf("192.168.1.24"), 4000u, "2")), emptyList()).isEmpty())
            RustPairing(unreadable, { null }).cancel()
        } finally {
            folder.deleteRecursively()
        }
    }
}
