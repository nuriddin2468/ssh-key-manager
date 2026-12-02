package dev.sshkeymanager.android.device

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import dev.sshkeymanager.android.core.LocalNetwork

/**
 * The phone's own networks, for the core to keep to the local network: a
 * computer's QR code is read only if it names addresses there.
 */
interface Networks {
    /** The phone's addresses and their prefixes on the network it uses now. */
    fun current(): List<LocalNetwork>

    /** Whether that network is Wi-Fi (or Ethernet), where the user's computers are. */
    fun onLocalNetwork(): Boolean
}

class PhoneNetworks(context: Context) : Networks {
    private val connectivity = context.getSystemService(ConnectivityManager::class.java)

    override fun current(): List<LocalNetwork> {
        val network = connectivity?.activeNetwork ?: return emptyList()
        val properties = connectivity.getLinkProperties(network) ?: return emptyList()
        return properties.linkAddresses.mapNotNull { link ->
            // An IPv6 address may carry its interface ("%wlan0"): the core
            // reads plain addresses.
            val address = link.address.hostAddress?.substringBefore('%') ?: return@mapNotNull null
            LocalNetwork(address, link.prefixLength.toUByte())
        }
    }

    override fun onLocalNetwork(): Boolean {
        val network = connectivity?.activeNetwork ?: return false
        val capabilities = connectivity.getNetworkCapabilities(network) ?: return false
        return capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
    }
}
