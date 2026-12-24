package dev.sshkeymanager.android

import android.app.Application
import android.content.ComponentName
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.SystemClock
import android.provider.Settings
import dev.sshkeymanager.android.autofill.AutofillBridge
import dev.sshkeymanager.android.autofill.RustAutofillBridge
import dev.sshkeymanager.android.biometric.FingerprintUnlock
import dev.sshkeymanager.android.biometric.KeystoreDeviceKeys
import dev.sshkeymanager.android.clipboard.Clipboard
import dev.sshkeymanager.android.clipboard.SecretClipboard
import dev.sshkeymanager.android.core.PhoneDevice
import dev.sshkeymanager.android.core.HostStore
import dev.sshkeymanager.android.core.PhoneVault
import dev.sshkeymanager.android.device.DeviceIdentity
import dev.sshkeymanager.android.device.Networks
import dev.sshkeymanager.android.device.StartOver
import dev.sshkeymanager.android.devices.AutoSync
import dev.sshkeymanager.android.devices.Discovery
import dev.sshkeymanager.android.devices.FirstSyncWait
import dev.sshkeymanager.android.devices.LocalNetworkAccess
import dev.sshkeymanager.android.devices.NsdDiscovery
import dev.sshkeymanager.android.devices.RustAuto
import dev.sshkeymanager.android.devices.RustSync
import dev.sshkeymanager.android.devices.SharedDiscovery
import dev.sshkeymanager.android.history.HistoryBridge
import dev.sshkeymanager.android.history.RustHistory
import dev.sshkeymanager.android.devices.SyncBridge
import dev.sshkeymanager.android.device.PhoneNetworks
import dev.sshkeymanager.android.pairing.PairingBridge
import dev.sshkeymanager.android.pairing.RustPairing
import dev.sshkeymanager.android.terminal.CoreHosts
import dev.sshkeymanager.android.terminal.CoreShellOpener
import dev.sshkeymanager.android.terminal.KeystorePhoneKeys
import dev.sshkeymanager.android.terminal.PhoneKeys
import dev.sshkeymanager.android.terminal.PrefsUserNames
import dev.sshkeymanager.android.terminal.SystemTerminalClipboard
import dev.sshkeymanager.android.terminal.TerminalService
import dev.sshkeymanager.android.terminal.TerminalSessions
import dev.sshkeymanager.android.terminal.UserNames
import dev.sshkeymanager.android.vault.AutoLock
import dev.sshkeymanager.android.vault.Deadline
import dev.sshkeymanager.android.vault.JobDeadlines
import dev.sshkeymanager.android.vault.LockSettings
import dev.sshkeymanager.android.vault.PasswordPolicy
import dev.sshkeymanager.android.vault.Prefs
import dev.sshkeymanager.android.vault.RustVaultBridge
import dev.sshkeymanager.android.vault.VaultBridge
import dev.sshkeymanager.android.vault.VaultSession
import dev.sshkeymanager.android.vault.VaultState
import dev.sshkeymanager.android.update.AndroidUpdateSystem
import dev.sshkeymanager.android.update.CoreManifestReader
import dev.sshkeymanager.android.update.HttpUpdateNet
import dev.sshkeymanager.android.update.SystemUpdateJobs
import dev.sshkeymanager.android.update.SystemUpdateNotices
import dev.sshkeymanager.android.update.UpdateSource
import dev.sshkeymanager.android.update.Updater
import dev.sshkeymanager.android.update.userAgent
import androidx.core.content.ContextCompat
import java.io.File
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * The app's long-lived parts, made once per process: the vault in the core
 * and what opens, locks and copies from it, and the hosts the phone carries.
 */
class AppGraph(private val app: Application) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    private val prefs = Prefs(app)

    /** The user names typed for servers whose settings name none, on this phone only. */
    private val typedUsers = PrefsUserNames(app)
    val userNames: UserNames get() = typedUsers

    private val startOver =
        StartOver(
            root = app.noBackupFilesDir,
            vault = vaultFolder(app),
            device = deviceFolder(app),
            hosts = hostsFolder(app),
            forgetKeys = StartOver::forgetKeystore,
            forgetSshKey = StartOver::forgetSshKey,
            forgetSettings = {
                prefs.forgetVault()
                typedUsers.forgetAll()
            },
        )

    // Before anything below reads the files of the vault that went.
    init {
        startOver.finish()
    }

    /** The core's vault object, kept for the debug build's test vault. */
    val phoneVault = PhoneVault(vaultFolder(app).path)
    val vault: VaultBridge = RustVaultBridge(phoneVault)

    /** Autofill's questions to the same vault; run them through [session]. */
    val autofill: AutofillBridge = RustAutofillBridge(phoneVault)

    /**
     * The host blocks and server keys the phone carries, which a sync with a
     * computer replaces and the terminal reads. Reads nothing until asked.
     */
    val hostStore = HostStore(hostsFolder(app).path)
    val settings: LockSettings = prefs
    private val deadlines = JobDeadlines(app)
    val clipboard: Clipboard = SecretClipboard(app, deadlines, scope)

    /** Every call into the core's vault, and Keystore around it: one at a time, in order, off the main thread. */
    private val vaultThread = Dispatchers.IO.limitedParallelism(1)

    val session =
        VaultSession(
            vault = vault,
            fingerprint = FingerprintUnlock(vault, KeystoreDeviceKeys(app), prefs, vaultThread),
            policy = PasswordPolicy(prefs, bootCount = ::bootCount, wallClock = System::currentTimeMillis),
            settings = prefs,
            autoLock = AutoLock(SystemClock::elapsedRealtime),
            deadlines = deadlines,
            scope = scope,
            vaultThread = vaultThread,
            onLock = clipboard::clearSecret,
            // Made below: called only once the user changed something.
            onChange = { autoSync.changed() },
            // Without one that waits, the device key isn't read for it.
            useRecoveryKey = { master ->
                phoneVault.recoveryWaits(deviceFolder(app).path) && device.useRecoveryKey(master)
            },
            newerKeyWaits = { phoneVault.newerRecoveryKeyWaits(deviceFolder(app).path) },
        )

    /** The phone's own SSH key, in Keystore. */
    val phoneKeys: PhoneKeys = KeystorePhoneKeys(app, startOver.oldSshKey)

    /**
     * The open terminal sessions: they outlive screens and the vault's lock,
     * with the foreground service running while one is connected.
     */
    val terminals =
        TerminalSessions(
            scope = scope,
            io = Dispatchers.IO,
            hosts = CoreHosts(hostStore),
            keys = phoneKeys,
            opener = CoreShellOpener(phoneVault),
            vaultUser = { alias ->
                runCatching { withContext(vaultThread) { phoneVault.serverLogin(alias)?.username } }.getOrNull()
            },
            users = userNames,
            clipboard = SystemTerminalClipboard(app),
            onUse = session::touch,
            onKeyKept = { autoSync.changed() },
        )

    init {
        scope.launch {
            var running = false
            terminals.live.collect { live ->
                TerminalService.update(app, live.map { it.alias }, running)
                running = live.isNotEmpty()
            }
        }
    }


    private val identity = DeviceIdentity(deviceFolder(app))

    /**
     * This phone as one of the user's devices (step E): its device key, from
     * Keystore, on first use. Reading it may take a moment: first use is off
     * the main thread (pairing, sync). A key that can't be read now throws,
     * and the next use tries again.
     */
    private val made =
        lazy {
            val key = identity.load()
            try {
                val name = prefs.deviceName ?: DeviceIdentity.phoneName(app)
                PhoneDevice(deviceFolder(app).path, key, name, phoneVault, hostStore).also {
                    // Best effort: only for retiring its record should the key
                    // ever be gone.
                    runCatching { identity.remember(it.key()) }
                    // Its first `Hello` says the switch as it is.
                    it.setAutoSync(prefs.autoSync, false)
                }
            } finally {
                key.fill(0)
            }
        }
    val device: PhoneDevice by made

    /** The device, if it was made already; never makes it. */
    private fun madeDevice(): PhoneDevice? = if (made.isInitialized()) made.value else null

    /** The phone's own networks, to keep to the local network. */
    val networks: Networks = PhoneNetworks(app)

    /** Adding this phone by a computer's QR code. */
    val pairing: PairingBridge = RustPairing({ device }, ::madeDevice)

    /** Syncing with the user's devices, and finding them on the Wi-Fi. */
    /** Made-up devices in place of the real ones (debug builds only, DebugTools.devices). */
    private val sampleDevices = DebugTools.devices(app) { prefs.autoSync }

    val syncing: SyncBridge = sampleDevices?.first ?: RustSync({ device }, ::madeDevice, prefs, identity, phoneKeys, startOver.aside, ::startAgain, hostStore::gitSites)

    /** The sync history and its Undo (docs/sync-history.md); a debug build's may be made-up (DebugTools). */
    val history: HistoryBridge = DebugTools.history(app) ?: RustHistory({ device }, ::madeDevice)

    /** Whether the phone may use the local network: asked for on Android 17. */
    val localNetwork = LocalNetworkAccess {
        Build.VERSION.SDK_INT < ANDROID_17 ||
            ContextCompat.checkSelfPermission(app, ACCESS_LOCAL_NETWORK) == PackageManager.PERMISSION_GRANTED
    }
    /** One browse for the Devices screen and automatic syncs; each looks through a client of its own. */
    private val sharedDiscovery = SharedDiscovery(NsdDiscovery(app))
    val discovery: Discovery = sampleDevices?.second ?: sharedDiscovery.client()

    /**
     * Syncing automatically (docs/auto-sync.md, section 5): while the
     * switch is on, the app on screen and the vault unlocked.
     */
    val autoSync: AutoSync =
        AutoSync(
            bridge = RustAuto({ device }, ::madeDevice),
            discovery = sharedDiscovery.client(),
            networks = networks,
            access = localNetwork,
            setting = prefs,
            scope = scope,
            io = Dispatchers.IO,
            onChanged = { session.changed() },
            clock = SystemClock::elapsedRealtime,
        )

    init {
        scope.launch {
            session.vaultState.collect { state ->
                if (state is VaultState.Unlocked) autoSync.unlocked() else autoSync.locked()
            }
        }
    }

    /** The new computer this phone gave its vault to, until it synced with it. */
    val firstSync = FirstSyncWait()

    /**
     * The app's own update check: GitHub's latest release, or a debug
     * build's test server (DebugTools). The APK downloads into the cache,
     * in a folder of its own that is deleted after. It never replaces the
     * app by itself while the app is in use.
     */
    val updates =
        Updater(
            source = DebugTools.updateSource(app) ?: UpdateSource.RELEASE,
            reader = CoreManifestReader,
            net = HttpUpdateNet(userAgent(runCatching { app.packageManager.getPackageInfo(app.packageName, 0).versionName }.getOrNull())),
            system = AndroidUpdateSystem(app),
            prefs = prefs,
            folder = File(app.cacheDir, "update"),
            kept = File(app.noBackupFilesDir, "latest-android.json"),
            jobs = SystemUpdateJobs(app),
            notices = SystemUpdateNotices(app),
            inUse = { onScreen() || session.vaultState.value is VaultState.Unlocked || terminals.live.value.isNotEmpty() },
            onScreen = ::onScreen,
            language = { app.resources.configuration.locales[0].language },
            clock = System::currentTimeMillis,
            scope = scope,
            io = Dispatchers.IO,
        )

    /**
     * Starts the app again, for [startOver] to finish: the vault is gone
     * from its folder, and nothing of it is to stay in memory. Open sessions
     * end with the process.
     */
    fun startAgain() {
        runCatching {
            clipboard.clearSecret()
            app.startActivity(Intent.makeRestartActivityTask(ComponentName(app, MainActivity::class.java)))
        }
        Runtime.getRuntime().exit(0)
    }

    /** A job came due, maybe in a process started just for it; returns work still under way. */
    fun onDeadline(deadline: Deadline): Job? =
        when (deadline) {
            Deadline.LOCK -> session.lockDeadline()
            Deadline.CLEAR_CLIPBOARD -> {
                clipboard.clearSecret()
                null
            }
        }

    private fun onScreen(): Boolean = (app as? SshkmApplication)?.onScreen == true

    /** How many times the phone has started: another number means it restarted. */
    private fun bootCount(): Int = Settings.Global.getInt(app.contentResolver, Settings.Global.BOOT_COUNT, -1)

    companion object {
        private const val ANDROID_17 = 37
        private const val ACCESS_LOCAL_NETWORK = "android.permission.ACCESS_LOCAL_NETWORK"

        /**
         * The vault's folder: `vault.kdbx`, `vault.keys` and `backups/`, in
         * the app's storage that Android never backs up.
         */
        fun vaultFolder(app: Application) = File(app.noBackupFilesDir, "vault")

        /** The device key and what sync keeps: in the storage Android never backs up. */
        fun deviceFolder(app: Application) = File(app.noBackupFilesDir, "device")

        /** Whether the phone has a vault, read from the disk alone (the core names the file `vault.kdbx`). */
        fun hasVault(app: Application) = File(vaultFolder(app), "vault.kdbx").exists()

        /**
         * The carried hosts' folder: `current`, the files of the generation it
         * names and `backups/`, next to the vault (see the core's `HostStore`).
         */
        fun hostsFolder(app: Application) = File(app.noBackupFilesDir, "hosts")
    }
}
