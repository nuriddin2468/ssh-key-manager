package dev.sshkeymanager.android.device

import dev.sshkeymanager.android.core.LocalNetwork
import java.net.InetAddress
import org.junit.Assert.assertEquals
import org.junit.Test

class PhoneNetworksTest {
    private fun at(address: String, prefix: Int) = InetAddress.getByName(address) to prefix

    private fun up(name: String, vararg addresses: Pair<InetAddress, Int>, pointToPoint: Boolean = false) =
        PhoneInterface(name, up = true, loopback = false, pointToPoint = pointToPoint, addresses = addresses.toList())

    @Test
    fun `the phone's hotspot is a local network, beside the Wi-Fi it is on`() {
        val interfaces =
            listOf(
                // The Wi-Fi the phone is on, which Android connects it through.
                up("wlan0", at("192.168.0.234", 23)),
                // Its hotspot: served by the phone, so Android knows no network for it.
                up("swlan0", at("192.168.43.1", 24), at("fe80::1", 64)),
            )
        assertEquals(
            listOf(LocalNetwork("192.168.43.1", 24u)),
            servedNetworks(interfaces, connected = setOf("wlan0")),
        )
    }

    @Test
    fun `USB tethering counts the same way, a link-local one too`() {
        val interfaces = listOf(up("ncm0", at("10.42.0.1", 24)), up("rndis0", at("169.254.12.1", 16)))
        assertEquals(
            listOf(LocalNetwork("10.42.0.1", 24u), LocalNetwork("169.254.12.1", 16u)),
            servedNetworks(interfaces, connected = emptySet()),
        )
    }

    @Test
    fun `mobile data the phone can't see as a network is still no hotspot`() {
        // A carrier's IMS network (calls): hidden from apps, so not among the
        // networks Android lists, with a private address all the same.
        val interfaces =
            listOf(
                up("rmnet_data1", at("10.33.12.7", 24)),
                up("ccmni2", at("10.44.0.9", 24)),
                up("v4-rmnet_data0", at("192.168.200.1", 24)),
                // Nor an interface of a name no hotspot or tethering goes by.
                up("eth9", at("192.168.7.1", 24)),
            )
        assertEquals(emptyList<LocalNetwork>(), servedNetworks(interfaces, connected = emptySet()))
    }

    @Test
    fun `a served network is an IPv4 one`() {
        // Link-local and site-local IPv6 only: no network the core takes.
        val interfaces = listOf(up("ap0", at("fe80::1", 64), at("fec0::1", 64)))
        assertEquals(emptyList<LocalNetwork>(), servedNetworks(interfaces, connected = emptySet()))
        assertEquals(
            listOf(LocalNetwork("192.168.43.1", 24u)),
            servedNetworks(listOf(up("ap0", at("fe80::1", 64), at("192.168.43.1", 24))), connected = emptySet()),
        )
    }

    @Test
    fun `what isn't a network the phone serves to nearby devices is left out`() {
        val interfaces =
            listOf(
                // Mobile data and a VPN: networks Android connects the phone through,
                // private addresses or not; the Wi-Fi it is on, too.
                up("rmnet_data0", at("10.120.7.3", 28)),
                up("tun0", at("10.8.0.2", 24)),
                up("wlan0", at("192.168.0.234", 23)),
                // A tunnel, a loopback, one that is down, named as a hotspot is or not.
                up("ppp0", at("10.64.64.64", 24), pointToPoint = true),
                up("wlan3", at("10.64.65.1", 24), pointToPoint = true),
                PhoneInterface("lo", up = true, loopback = true, pointToPoint = false, addresses = listOf(at("127.0.0.1", 8))),
                PhoneInterface("ap9", up = true, loopback = true, pointToPoint = false, addresses = listOf(at("10.9.9.9", 24))),
                PhoneInterface("swlan0", up = false, loopback = false, pointToPoint = false, addresses = listOf(at("192.168.43.1", 24))),
                // A public address, IPv6 only, a single address (/31, /32), the 464XLAT one.
                up("wlan1", at("203.0.113.9", 24)),
                up("wlan2", at("fd00::1", 64)),
                up("ap1", at("192.168.50.1", 31)),
                up("ap2", at("192.168.51.1", 32)),
                up("v4-rmnet_data0", at("192.0.0.4", 29)),
            )
        assertEquals(emptyList<LocalNetwork>(), servedNetworks(interfaces, connected = setOf("rmnet_data0", "tun0", "wlan0")))
    }
}
