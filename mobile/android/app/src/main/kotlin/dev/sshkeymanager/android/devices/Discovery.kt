package dev.sshkeymanager.android.devices

import android.content.Context
import android.net.nsd.DiscoveryRequest
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.os.ext.SdkExtensions
import dev.sshkeymanager.android.core.FoundService
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors

/**
 * Finding the user's devices on the Wi-Fi, and being found by them, with
 * Android's NsdManager (docs/phone-sync.md): `_sshkm-own._tcp`, the
 * service computers announce to their own devices. The core recognises
 * whose each one is; nothing here does. Tests stand in for it.
 */
interface Discovery {
    /** Starts looking; `onChange` gets every service found so far, on a thread of its own. `onDenied` when Android refuses. */
    fun start(onChange: (List<FoundService>) -> Unit, onDenied: () -> Unit)

    fun stop()

    /**
     * Announces this phone under each of `names` on `port`, in place of what
     * it announced before; `onResult` says, once, whether Android registered
     * them all.
     */
    fun announce(names: List<String>, port: Int, onResult: (Boolean) -> Unit)

    fun withdraw()
}

class NsdDiscovery(context: Context) : Discovery {
    private val nsd = context.getSystemService(NsdManager::class.java)
    private val wifi = context.applicationContext.getSystemService(WifiManager::class.java)
    private val executor = Executors.newSingleThreadExecutor()
    private val services = ConcurrentHashMap<String, FoundService>()
    private var discovery: NsdManager.DiscoveryListener? = null
    private val callbacks = ConcurrentHashMap<String, NsdManager.ServiceInfoCallback>()
    private val registrations = mutableListOf<NsdManager.RegistrationListener>()
    private var multicast: WifiManager.MulticastLock? = null

    /** Resolving one at a time, as Android before 14 asks. */
    private val waiting = ArrayDeque<NsdServiceInfo>()
    private var resolving = false

    @Synchronized
    override fun start(onChange: (List<FoundService>) -> Unit, onDenied: () -> Unit) {
        stop()
        if (needsMulticastLock()) {
            multicast = wifi?.createMulticastLock("sshkm-devices")?.apply {
                setReferenceCounted(false)
                acquire()
            }
        }
        val listener =
            object : NsdManager.DiscoveryListener {
                override fun onServiceFound(info: NsdServiceInfo) = resolve(info, onChange)

                override fun onServiceLost(info: NsdServiceInfo) {
                    services.remove(info.serviceName)
                    callbacks.remove(info.serviceName)?.let(::unregister)
                    onChange(services.values.toList())
                }

                override fun onStartDiscoveryFailed(type: String, code: Int) {
                    if (code == NsdManager.FAILURE_PERMISSION_DENIED) onDenied()
                }

                override fun onStopDiscoveryFailed(type: String, code: Int) {}

                override fun onDiscoveryStarted(type: String) {}

                override fun onDiscoveryStopped(type: String) {}
            }
        discovery = listener
        try {
            if (Build.VERSION.SDK_INT >= ANDROID_17) {
                // No system picker: the app asks for the local network itself.
                val request = DiscoveryRequest.Builder(TYPE).setFlags(DiscoveryRequest.FLAG_NO_PICKER).build()
                nsd.discoverServices(request, executor, listener)
            } else {
                nsd.discoverServices(TYPE, NsdManager.PROTOCOL_DNS_SD, listener)
            }
        } catch (_: SecurityException) {
            onDenied()
        }
    }

    private fun resolve(info: NsdServiceInfo, onChange: (List<FoundService>) -> Unit) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val callback =
                object : NsdManager.ServiceInfoCallback {
                    override fun onServiceUpdated(updated: NsdServiceInfo) {
                        services[updated.serviceName] = found(updated)
                        onChange(services.values.toList())
                    }

                    override fun onServiceLost() {
                        services.remove(info.serviceName)
                        onChange(services.values.toList())
                    }

                    override fun onServiceInfoCallbackRegistrationFailed(code: Int) {}

                    override fun onServiceInfoCallbackUnregistered() {}
                }
            callbacks.put(info.serviceName, callback)?.let(::unregister)
            runCatching { nsd.registerServiceInfoCallback(info, executor, callback) }
        } else {
            synchronized(waiting) {
                waiting.addLast(info)
                if (!resolving) next(onChange)
            }
        }
    }

    private fun unregister(callback: NsdManager.ServiceInfoCallback) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            runCatching { nsd.unregisterServiceInfoCallback(callback) }
        }
    }

    @Suppress("DEPRECATION")
    private fun next(onChange: (List<FoundService>) -> Unit) {
        val info = synchronized(waiting) { waiting.removeFirstOrNull().also { resolving = it != null } } ?: return
        nsd.resolveService(
            info,
            object : NsdManager.ResolveListener {
                override fun onServiceResolved(resolved: NsdServiceInfo) {
                    services[resolved.serviceName] = found(resolved)
                    onChange(services.values.toList())
                    next(onChange)
                }

                override fun onResolveFailed(failed: NsdServiceInfo, code: Int) = next(onChange)
            },
        )
    }

    @Synchronized
    override fun stop() {
        discovery?.let { runCatching { nsd.stopServiceDiscovery(it) } }
        discovery = null
        callbacks.values.forEach(::unregister)
        callbacks.clear()
        synchronized(waiting) { waiting.clear() }
        services.clear()
        multicast?.let { if (it.isHeld) it.release() }
        multicast = null
    }

    @Synchronized
    override fun announce(names: List<String>, port: Int, onResult: (Boolean) -> Unit) {
        withdraw()
        val result = Announced(names.size, onResult)
        for (name in names) {
            val info =
                NsdServiceInfo().apply {
                    serviceName = name
                    serviceType = TYPE
                    setPort(port)
                    setAttribute("v", OWN_VERSION)
                }
            val listener =
                object : NsdManager.RegistrationListener {
                    override fun onServiceRegistered(info: NsdServiceInfo) = result.one(true)

                    override fun onRegistrationFailed(info: NsdServiceInfo, code: Int) = result.one(false)

                    override fun onServiceUnregistered(info: NsdServiceInfo) {}

                    override fun onUnregistrationFailed(info: NsdServiceInfo, code: Int) {}
                }
            try {
                nsd.registerService(info, NsdManager.PROTOCOL_DNS_SD, listener)
                registrations += listener
            } catch (_: RuntimeException) {
                // Refused outright (no permission, or a listener in use).
                result.one(false)
            }
        }
    }

    @Synchronized
    override fun withdraw() {
        registrations.forEach { runCatching { nsd.unregisterService(it) } }
        registrations.clear()
    }

    private fun found(info: NsdServiceInfo): FoundService {
        val addresses =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                info.hostAddresses
            } else {
                @Suppress("DEPRECATION")
                listOfNotNull(info.host)
            }
        return FoundService(
            name = info.serviceName,
            addresses = addresses.mapNotNull { it.hostAddress?.substringBefore('%') },
            port = info.port.toUShort(),
            version = info.attributes["v"]?.toString(Charsets.UTF_8),
        )
    }

    /**
     * Whether NsdManager needs Wi-Fi's multicast lock to hear others: on
     * Android 10 to 13 before the T extension 7 update, which lets the
     * system manage it for apps in the foreground.
     */
    private fun needsMulticastLock(): Boolean =
        when {
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE -> false
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.R ->
                SdkExtensions.getExtensionVersion(Build.VERSION_CODES.TIRAMISU) < 7
            else -> true
        }

    companion object {
        /** NsdManager's form of `_sshkm-own._tcp.local.` */
        const val TYPE = "_sshkm-own._tcp"
        private const val OWN_VERSION = "2"
        private const val ANDROID_17 = 37
    }
}

/**
 * What came of announcing `count` names, told to `onResult` once all are
 * registered or refused: whether any device can find this phone. One name
 * refused doesn't take the others off the network to try again.
 */
internal class Announced(count: Int, private val onResult: (Boolean) -> Unit) {
    private var left = count
    private var any = false

    /** One name was registered, or refused; on NsdManager's thread. */
    fun one(ok: Boolean) {
        val result =
            synchronized(this) {
                left--
                any = any || ok
                if (left != 0) return
                any
            }
        onResult(result)
    }
}

/**
 * One browse for everyone who looks: the Devices screen and automatic syncs
 * ([AutoSync]) each get a [client], and [inner] browses while one of them
 * does. A client that starts while another looks hears what was found so
 * far at once. Announcing is the Devices screen's alone: it passes through.
 */
class SharedDiscovery(private val inner: Discovery) {
    private val clients = mutableSetOf<Client>()
    private var latest: List<FoundService> = emptyList()

    /** What a late client hears first, off the caller's thread. */
    private val executor = Executors.newSingleThreadExecutor()

    fun client(): Discovery = Client()

    private fun changed(services: List<FoundService>) {
        val now = synchronized(clients) {
            latest = services
            clients.toList()
        }
        now.forEach { it.change?.invoke(services) }
    }

    private fun denied() {
        synchronized(clients) { clients.toList() }.forEach { it.deny?.invoke() }
    }

    private inner class Client : Discovery {
        @Volatile var change: ((List<FoundService>) -> Unit)? = null

        @Volatile var deny: (() -> Unit)? = null

        override fun start(onChange: (List<FoundService>) -> Unit, onDenied: () -> Unit) {
            synchronized(clients) {
                change = onChange
                deny = onDenied
                if (clients.isEmpty()) {
                    clients += this
                    latest = emptyList()
                    inner.start(::changed, ::denied)
                } else {
                    clients += this
                    val found = latest
                    executor.execute { change?.invoke(found) }
                }
            }
        }

        override fun stop() {
            synchronized(clients) {
                change = null
                deny = null
                if (!clients.remove(this)) return
                if (clients.isEmpty()) {
                    inner.stop()
                    latest = emptyList()
                }
            }
        }

        override fun announce(names: List<String>, port: Int, onResult: (Boolean) -> Unit) = inner.announce(names, port, onResult)

        override fun withdraw() = inner.withdraw()
    }
}
