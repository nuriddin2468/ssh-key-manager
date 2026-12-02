package dev.sshkeymanager.android

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import dev.sshkeymanager.android.device.PhoneNetworks
import dev.sshkeymanager.android.device.systemInterfaces
import java.net.Inet4Address
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * What the app reads of the phone's interfaces, on a device (the hotspot's
 * addresses come from there): since Android 11 an app sees only interfaces
 * with an address, without hardware addresses, but their IP addresses and
 * flags are still there.
 */
@RunWith(AndroidJUnit4::class)
class PhoneNetworksTest {
    @Test
    fun theInterfacesAndTheirAddressesAreReadable() {
        val interfaces = systemInterfaces()
        // The emulator's Wi-Fi: up, not loopback, with its IPv4 address and prefix.
        assertTrue(
            interfaces.toString(),
            interfaces.any { phoneInterface ->
                phoneInterface.up &&
                    !phoneInterface.loopback &&
                    phoneInterface.addresses.any { (address, prefix) ->
                        address is Inet4Address && !address.isLoopbackAddress && prefix in 1..32
                    }
            },
        )
        assertTrue(interfaces.toString(), interfaces.any { it.loopback })
    }

    @Test
    fun theWiFiIsALocalNetwork() {
        val networks = PhoneNetworks(InstrumentationRegistry.getInstrumentation().targetContext)
        assertTrue(networks.onLocalNetwork())
        assertTrue(networks.current().isNotEmpty())
    }
}
