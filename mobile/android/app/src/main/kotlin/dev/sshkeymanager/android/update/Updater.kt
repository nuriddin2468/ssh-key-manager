package dev.sshkeymanager.android.update

import android.content.Intent
import dev.sshkeymanager.android.core.AppUpdate
import java.io.File
import java.security.MessageDigest
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Where the update check is. */
sealed interface UpdateState {
    /** Not checked since the app started. */
    data object Idle : UpdateState

    data object Checking : UpdateState

    data object UpToDate : UpdateState

    data class Available(val update: AppUpdate) : UpdateState

    /** [done] from 0 to 1. */
    data class Downloading(val update: AppUpdate, val done: Float) : UpdateState

    /** Handed to Android, which asks the user; [confirm] is its question, for the screen to show once. */
    data class Installing(val update: AppUpdate, val confirm: Intent? = null) : UpdateState

    data class Failed(val update: AppUpdate?, val problem: Problem, val refusal: Refusal? = null) : UpdateState
}

enum class Problem {
    /** The check didn't reach GitHub, or the manifest was refused. */
    CHECK,

    /** The APK didn't download. */
    DOWNLOAD,

    /** The APK downloaded but isn't one to install ([UpdateState.Failed.refusal]). */
    REFUSED,

    /** Android didn't install it. */
    INSTALL,
}

/** What the update check remembers, outside the vault. */
interface UpdatePrefs {
    /** Check once a day by itself (on unless turned off). */
    var autoCheck: Boolean

    /** When the last check started, in wall-clock milliseconds; 0 if never. */
    var lastCheck: Long

    /** The version whose banner was put off with "Later". */
    var laterVersion: String?
}

/** The core's reading of the manifest (crates/sshkm-mobile/src/update.rs). */
fun interface ManifestReader {
    fun read(manifest: ByteArray, apkPrefix: String, installedVersionCode: Long, language: String): AppUpdate?
}

/** Android's half: what is installed, what an APK is, and installing it. */
interface UpdateSystem {
    fun installed(): ApkFacts

    fun archive(file: File): ApkFacts?

    /** Whether the user let this app install apps ("Install unknown apps"). */
    fun canInstall(): Boolean

    /** Hands [file] to Android's package installer; the answer comes to [Updater.onInstallStatus]. */
    fun install(file: File, update: AppUpdate)

    /** Gives up this app's install sessions that Android hasn't finished. */
    fun abandon()
}

/** The network's half, replaceable in tests. */
interface UpdateNet {
    fun manifest(source: UpdateSource): ByteArray

    /** Downloads [url] to [file], at most [size] bytes, telling [progress]; returns its SHA-256, lowercase hex. */
    fun apk(url: String, source: UpdateSource, size: Long, file: File, progress: (Float) -> Unit): String
}

/**
 * The app's update check, as the desktop app's: at most once a day by itself
 * while it is on (Settings → Check for updates), or when asked. A newer
 * version shows a banner; updating downloads its APK into the app's private
 * cache, checks it ([refusal]) and hands it to Android, which asks the user
 * and installs it over the app, keeping its data. The file is deleted
 * whatever happens. Nothing secret is involved: the request to GitHub says
 * which version is the latest, as the desktop app's does.
 */
class Updater(
    private val source: UpdateSource,
    private val reader: ManifestReader,
    private val net: UpdateNet,
    private val system: UpdateSystem,
    private val prefs: UpdatePrefs,
    private val folder: File,
    private val language: () -> String,
    private val clock: () -> Long,
    private val scope: CoroutineScope,
    private val io: CoroutineDispatcher,
) {
    private val current = MutableStateFlow<UpdateState>(UpdateState.Idle)
    val state: StateFlow<UpdateState> = current.asStateFlow()

    private val busy
        get() = current.value.let { it is UpdateState.Checking || it is UpdateState.Downloading || it is UpdateState.Installing }

    var autoCheck: Boolean
        get() = prefs.autoCheck
        set(value) {
            prefs.autoCheck = value
        }

    /** The app came on screen: checks if it's on and the last check was a day ago or more. */
    fun onForeground() {
        val since = clock() - prefs.lastCheck
        if (prefs.autoCheck && (since >= DAY_MILLIS || since < 0) && !busy) check()
    }

    /** "Check now". */
    fun check() {
        if (busy) return
        current.value = UpdateState.Checking
        prefs.lastCheck = clock()
        scope.launch {
            current.value =
                try {
                    val update =
                        withContext(io) {
                            reader.read(net.manifest(source), source.apkPrefix, system.installed().versionCode, language())
                        }
                    if (update == null) UpdateState.UpToDate else UpdateState.Available(update)
                } catch (_: Exception) {
                    UpdateState.Failed(null, Problem.CHECK)
                }
        }
    }

    /** Whether the banner shows for [update]: not after "Later" on its version. */
    fun bannerFor(update: AppUpdate): Boolean = prefs.laterVersion != update.version

    fun later(update: AppUpdate) {
        prefs.laterVersion = update.version
        // Re-emits, so the banner goes.
        current.value = UpdateState.Available(update)
    }

    fun canInstall(): Boolean = system.canInstall()

    /** Downloads, checks and installs [update]. The caller asked first if SSH sessions are open. */
    fun update(update: AppUpdate) {
        if (busy) return
        current.value = UpdateState.Downloading(update, 0f)
        scope.launch {
            val file = File(folder, "ssh-key-manager-android-${update.version}.apk")
            current.value =
                try {
                    withContext(io) { downloadAndCheck(update, file) }
                } catch (_: Exception) {
                    UpdateState.Failed(update, Problem.DOWNLOAD)
                } finally {
                    withContext(io) { folder.deleteRecursively() }
                }
        }
    }

    private fun downloadAndCheck(update: AppUpdate, file: File): UpdateState {
        folder.deleteRecursively()
        if (!folder.mkdirs()) throw DownloadException("no cache folder")
        val sha256 =
            net.apk(update.apkUrl, source, update.apkSize.toLong(), file) { done ->
                current.value = UpdateState.Downloading(update, done)
            }
        if (file.length() != update.apkSize.toLong()) return UpdateState.Failed(update, Problem.REFUSED, Refusal.CHECKSUM)
        refusal(update, sha256, system.archive(file), system.installed())?.let { reason ->
            return UpdateState.Failed(update, Problem.REFUSED, reason)
        }
        return try {
            // Android copies the file into its session before this returns.
            system.install(file, update)
            UpdateState.Installing(update)
        } catch (_: Exception) {
            UpdateState.Failed(update, Problem.INSTALL)
        }
    }

    /** Android's answer about the session [Updater.update] handed it. */
    fun onInstallStatus(status: InstallStatus) {
        val update =
            when (val state = current.value) {
                is UpdateState.Installing -> state.update
                else -> return
            }
        current.value =
            when (status) {
                is InstallStatus.NeedsUser -> UpdateState.Installing(update, status.confirm)
                // Android stops this app to replace it; until then, as installing.
                InstallStatus.Done -> UpdateState.Installing(update)
                InstallStatus.Cancelled -> UpdateState.Available(update)
                InstallStatus.Failed -> UpdateState.Failed(update, Problem.INSTALL)
            }
    }

    /**
     * "Cancel update" while Android has the APK: when the user left
     * Android's question (Home, recents) no answer comes, so this gives up
     * its session and offers the update again.
     */
    fun cancelInstall() {
        val state = current.value as? UpdateState.Installing ?: return
        // First, so the answer abandoning brings is ignored.
        current.value = UpdateState.Available(state.update)
        scope.launch { withContext(io) { runCatching { system.abandon() } } }
    }

    /** The screen showed Android's question. */
    fun confirmShown() {
        val state = current.value
        if (state is UpdateState.Installing && state.confirm != null) current.value = state.copy(confirm = null)
    }

    /** "Close" on a failure: back to what was offered, or to nothing. */
    fun dismissFailure() {
        val state = current.value as? UpdateState.Failed ?: return
        current.value = state.update?.let { UpdateState.Available(it) } ?: UpdateState.Idle
    }

    companion object {
        const val DAY_MILLIS = 24L * 60 * 60 * 1000
    }
}

/** What Android said about an install. */
sealed interface InstallStatus {
    data class NeedsUser(val confirm: Intent) : InstallStatus

    data object Done : InstallStatus

    data object Cancelled : InstallStatus

    data object Failed : InstallStatus
}

/** [UpdateNet] over HTTPS, with [download], as [userAgent]. */
class HttpUpdateNet(private val userAgent: String) : UpdateNet {
    override fun manifest(source: UpdateSource): ByteArray =
        download(source.manifestUrl, source, UpdateSource.MANIFEST_MAX_BYTES, userAgent) { body, _ -> body.readBytes() }

    override fun apk(url: String, source: UpdateSource, size: Long, file: File, progress: (Float) -> Unit): String {
        // The core checked it already; a second look costs nothing.
        if (!url.startsWith(source.apkPrefix)) throw DownloadException("not under the release downloads")
        return download(url, source, size, userAgent) { body, _ ->
            val digest = MessageDigest.getInstance("SHA-256")
            var done = 0L
            var shown = -1
            file.outputStream().use { out ->
                val buffer = ByteArray(64 * 1024)
                while (true) {
                    val read = body.read(buffer)
                    if (read < 0) break
                    out.write(buffer, 0, read)
                    digest.update(buffer, 0, read)
                    done += read
                    val percent = (done * 100 / size).toInt()
                    if (percent != shown) {
                        shown = percent
                        progress(done.toFloat() / size)
                    }
                }
                out.fd.sync()
            }
            digest.digest().toHex()
        }
    }
}
