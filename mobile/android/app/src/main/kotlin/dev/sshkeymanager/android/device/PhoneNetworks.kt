package dev.sshkeymanager.android.device

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import dev.sshkeymanager.android.core.LocalNetwork
import java.net.Inet4Address
import java.net.InetAddress
import java.net.NetworkInterface

/**
 * The phone's own networks, for the core to keep to the local network: a
 * computer's QR code is read only if it names addresses there.
 */
interface Networks {
    /**
     * The phone's addresses and their prefixes on the network it uses now,
     * and on a network it serves itself (its hotspot).
     */
    fun current(): List<LocalNetwork>

    /** Whether that network is Wi-Fi (or Ethernet), or the phone's own hotspot, where the user's computers are. */
    fun onLocalNetwork(): Boolean
}

/** One of the phone's network interfaces, as [NetworkInterface] tells of it. */
data class PhoneInterface(
    val name: String,
    val up: Boolean,
    val loopback: Boolean,
    val pointToPoint: Boolean,
    val addresses: List<Pair<InetAddress, Int>>,
)

/**
 * The names a hotspot's, USB or Bluetooth tethering's, or Wi-Fi Direct's
 * interface goes by. Mobile data's (`rmnet*`, `ccmni*`, and their 464XLAT
 * `v4-*`) never do: some of those networks (a carrier's IMS, for calls) are
 * hidden from apps, so not among `connected`, and have private addresses.
 */
private val SERVED_NAMES = listOf("ap", "swlan", "softap", "wlan", "rndis", "ncm", "usb", "bt-pan", "p2p")
private val MOBILE_NAMES = listOf("rmnet", "ccmni", "v4-")

/** Whether `name` is an interface the phone serves a network on. */
internal fun servedName(name: String): Boolean =
    SERVED_NAMES.any { name.startsWith(it) } && MOBILE_NAMES.none { name.startsWith(it) }

/**
 * The networks this phone serves itself: its hotspot (or USB tethering),
 * which a computer joins where the Wi-Fi keeps devices apart. Android knows
 * no network for them (it is the phone that serves them), so they are the
 * interfaces named as such that are up, not loopback or a tunnel, and none
 * of the networks Android connects the phone through (`connected`: Wi-Fi,
 * mobile data, a VPN), with a private or link-local IPv4 address on a
 * network of more than two addresses: the same rule as for the Wi-Fi.
 */
fun servedNetworks(interfaces: List<PhoneInterface>, connected: Set<String>): List<LocalNetwork> =
    interfaces
        .filter { it.up && !it.loopback && !it.pointToPoint && it.name !in connected && servedName(it.name) }
        .flatMap { phoneInterface ->
            phoneInterface.addresses.mapNotNull { (address, prefix) ->
                val local = address.isSiteLocalAddress || address.isLinkLocalAddress
                if (address !is Inet4Address || !local || prefix !in 1..30) return@mapNotNull null
                LocalNetwork(address.hostAddress ?: return@mapNotNull null, prefix.toUByte())
            }
        }

/**
 * The phone's interfaces with an address. Since Android 11 an app sees only
 * those, without hardware addresses; their IP addresses and flags are what
 * this needs.
 */
internal fun systemInterfaces(): List<PhoneInterface> =
    runCatching {
        NetworkInterface.getNetworkInterfaces()?.toList().orEmpty().map { phoneInterface ->
            PhoneInterface(
                name = phoneInterface.name,
                up = runCatching { phoneInterface.isUp }.getOrDefault(false),
                loopback = runCatching { phoneInterface.isLoopback }.getOrDefault(true),
                pointToPoint = runCatching { phoneInterface.isPointToPoint }.getOrDefault(true),
                addresses =
                    phoneInterface.interfaceAddresses.mapNotNull { address ->
                        address.address?.let { it to address.networkPrefixLength.toInt() }
                    },
            )
        }
    }.getOrDefault(emptyList())

class PhoneNetworks(
    context: Context,
    private val interfaces: () -> List<PhoneInterface> = ::systemInterfaces,
) : Networks {
    private val connectivity = context.getSystemService(ConnectivityManager::class.java)

    override fun current(): List<LocalNetwork> {
        val network = connectivity?.activeNetwork
        val properties = network?.let { connectivity.getLinkProperties(it) }
        val active =
            properties?.linkAddresses.orEmpty().mapNotNull { link ->
                // An IPv6 address may carry its interface ("%wlan0"): the core
                // reads plain addresses.
                val address = link.address.hostAddress?.substringBefore('%') ?: return@mapNotNull null
                LocalNetwork(address, link.prefixLength.toUByte())
            }
        return (active + served()).distinct()
    }

    override fun onLocalNetwork(): Boolean {
        val network = connectivity?.activeNetwork
        val capabilities = network?.let { connectivity.getNetworkCapabilities(it) }
        val wifi =
            capabilities != null &&
                (
                    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                        capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
                )
        return wifi || served().isNotEmpty()
    }

    private fun served(): List<LocalNetwork> = servedNetworks(interfaces(), connected())

    /** The interfaces of every network Android connects the phone through. */
    private fun connected(): Set<String> {
        val manager = connectivity ?: return emptySet()
        // The networks the phone uses; deprecated for callbacks that follow
        // them, which a one-off look doesn't need.
        @Suppress("DEPRECATION")
        val networks = manager.allNetworks
        return networks.mapNotNull { manager.getLinkProperties(it)?.interfaceName }.toSet()
    }
}
