package dev.sshkeymanager.android.update

import android.content.Intent
import dev.sshkeymanager.android.core.AppUpdate
import java.io.File
import java.security.MessageDigest
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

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

    /** Install new versions by itself (off unless turned on). */
    var autoInstall: Boolean

    /** The one offer to turn [autoInstall] on was answered. */
    var autoInstallAnswered: Boolean

    /** The version that didn't install by itself: the user is asked to update to it. */
    var leftToUser: String?

    /** The version a notification told of. */
    var notifiedVersion: String?

    /**
     * The version code installed when an update was last handed to Android,
     * 0 once its notes were shown. On disk before the setter returns:
     * Android ends the process to replace the app.
     */
    var updatedFrom: Long
}

/** What the update screens show of the settings. */
data class UpdateChoices(
    val autoCheck: Boolean,
    val autoInstall: Boolean,
    /** Whether this Android lets an app update itself without a question (12 and newer). */
    val canInstallItself: Boolean,
    /** Whether the user let this app install apps. */
    val canInstall: Boolean,
    val autoInstallAnswered: Boolean,
    val laterVersion: String?,
    val leftToUser: String?,
) {
    /** On, and nothing in its way. */
    val installsItself get() = autoCheck && autoInstall && canInstallItself && canInstall

    /** Whether to offer updating automatically: once, where it can work. */
    val offersAutoInstall get() = autoCheck && canInstallItself && !autoInstall && !autoInstallAnswered

    /** Whether [update] installs by itself, without the user. */
    fun installsItself(update: AppUpdate) = installsItself && leftToUser != update.version

    /** Whether the banner offers [update]: not after "Later" on its version, nor when it installs by itself. */
    fun bannerFor(update: AppUpdate) = laterVersion != update.version && !installsItself(update)
}

/** The core's reading of the manifest (crates/sshkm-mobile/src/update.rs). */
fun interface ManifestReader {
    fun read(manifest: ByteArray, apkPrefix: String, installedVersionCode: Long, language: String): AppUpdate?
}

/** Android's half: what is installed, what an APK is, and installing it. */
interface UpdateSystem {
    fun installed(): ApkFacts

    fun archive(file: File): ApkFacts?

    /** Whether this Android lets an app update itself without a question (12 and newer). */
    val canInstallItself: Boolean

    /** Whether the user let this app install apps ("Install unknown apps"). */
    fun canInstall(): Boolean

    /** Hands [file] to Android's package installer; the answer comes to [Updater.onInstallStatus]. */
    fun install(file: File, update: AppUpdate)

    /** Gives up this app's install sessions that Android hasn't finished. */
    fun abandon()
}

/** The jobs Android starts the app for, also in the background and after a restart. */
interface UpdateJobs {
    /** Look for a new version now and then ([Updater.daily]), or no longer. */
    fun daily(on: Boolean)

    /** Install an APK of [size] bytes once the phone is on Wi-Fi ([Updater.installByItself]), if that isn't planned yet. */
    fun install(size: Long)

    fun cancelInstall()
}

/** The notification that a new version is there. */
interface UpdateNotices {
    /** Tells of [version]; `false` if the user doesn't let the app notify. */
    fun available(version: String): Boolean

    fun clear()
}

/** The network's half, replaceable in tests. */
interface UpdateNet {
    fun manifest(source: UpdateSource): ByteArray

    /** Downloads [url] to [file], at most [size] bytes, telling [progress]; returns its SHA-256, lowercase hex. */
    fun apk(url: String, source: UpdateSource, size: Long, file: File, progress: (Float) -> Unit): String
}

/**
 * The app's update check, as the desktop app's: at most once a day by itself
 * while it is on (Settings → Check for updates), also with the app closed, or
 * when asked. A newer version shows a banner, and a notification if the app
 * is closed; updating downloads its APK into the app's private cache, checks
 * it ([refusal]) and hands it to Android, which installs it over the app,
 * keeping its data, and may ask the user first. The file is deleted whatever
 * happens. Nothing secret is involved: the request to GitHub says which
 * version is the latest, as the desktop app's does.
 *
 * With "Update automatically" on, a new version installs by itself on Wi-Fi
 * while the app isn't in use ([inUse]): installing ends the app, and with it
 * open sessions and an unlocked vault. If Android wants the user for it, or
 * it fails, that version is left to the user, as with the switch off.
 *
 * The manifest that offered the newest version is kept in [kept], so the
 * offer outlives the process, and the notes can be shown once after the
 * update.
 */
class Updater(
    private val source: UpdateSource,
    private val reader: ManifestReader,
    private val net: UpdateNet,
    private val system: UpdateSystem,
    private val prefs: UpdatePrefs,
    private val folder: File,
    private val kept: File,
    private val jobs: UpdateJobs,
    private val notices: UpdateNotices,
    /** On screen, the vault unlocked or a session open: no time to replace the app. */
    private val inUse: () -> Boolean,
    private val onScreen: () -> Boolean,
    private val language: () -> String,
    private val clock: () -> Long,
    private val scope: CoroutineScope,
    private val io: CoroutineDispatcher,
) {
    private val current = MutableStateFlow<UpdateState>(UpdateState.Idle)
    val state: StateFlow<UpdateState> = current.asStateFlow()

    private val chosen = MutableStateFlow(read(canInstall = false))
    val choices: StateFlow<UpdateChoices> = chosen.asStateFlow()

    private val done = MutableStateFlow<AppUpdate?>(null)

    /** The update that was installed, with its notes, until [dismissUpdated]. */
    val updated: StateFlow<AppUpdate?> = done.asStateFlow()

    /** Where Android's answer goes while an update installs by itself. */
    private var quiet: CompletableDeferred<InstallStatus>? = null

    private val busy
        get() = current.value.let { it is UpdateState.Checking || it is UpdateState.Downloading || it is UpdateState.Installing }

    private fun read(canInstall: Boolean) =
        UpdateChoices(
            autoCheck = prefs.autoCheck,
            autoInstall = prefs.autoInstall,
            canInstallItself = system.canInstallItself,
            canInstall = canInstall,
            autoInstallAnswered = prefs.autoInstallAnswered,
            laterVersion = prefs.laterVersion,
            leftToUser = prefs.leftToUser,
        )

    private fun refresh() {
        chosen.value = read(system.canInstall())
    }

    fun setAutoCheck(on: Boolean) {
        prefs.autoCheck = on
        refresh()
        jobs.daily(on)
        if (on) plan() else jobs.cancelInstall()
    }

    /** The switch, or the answer to its one offer. */
    fun setAutoInstall(on: Boolean) {
        prefs.autoInstall = on
        prefs.autoInstallAnswered = true
        // Turned on again: what was left to the user may try again too.
        if (on) prefs.leftToUser = null
        refresh()
        if (on) plan() else jobs.cancelInstall()
    }

    /** What the last process knew: the version it offered, or the update that ended it. Once per process. */
    private val restored =
        scope.async(start = CoroutineStart.LAZY) {
            val (offered, installed) = withContext(io) { readKept() }
            done.value = installed
            if (offered != null && current.value == UpdateState.Idle) current.value = UpdateState.Available(offered)
        }

    private fun readKept(): Pair<AppUpdate?, AppUpdate?> =
        try {
            val installed = system.installed().versionCode
            val from = prefs.updatedFrom
            // The update it was written down for didn't happen.
            if (from >= installed) prefs.updatedFrom = 0
            if (!kept.exists() || kept.length() > UpdateSource.MANIFEST_MAX_BYTES) return null to null
            val manifest = kept.readBytes()
            val offered = reader.read(manifest, source.apkPrefix, installed, language())
            val done =
                if (from in 1..<installed) {
                    reader.read(manifest, source.apkPrefix, from, language())?.takeIf { it.versionCode.toLong() == installed }
                } else {
                    null
                }
            offered to done
        } catch (_: Exception) {
            null to null
        }

    /** The app came on screen: checks if it's on and the last check was a day ago or more. */
    fun onForeground() {
        refresh()
        scope.launch {
            restored.await()
            if (due() && !busy) runCheck()
            plan()
            withContext(io) {
                notices.clear()
                jobs.daily(prefs.autoCheck)
            }
        }
    }

    private fun due(): Boolean {
        val since = clock() - prefs.lastCheck
        return prefs.autoCheck && (since >= DAY_MILLIS || since < 0)
    }

    /**
     * The job that looks for a new version while the app is closed. It comes
     * more often than once a day, so that a check is never much later than
     * one after the last.
     */
    fun daily(finished: () -> Unit): Job =
        scope.launch {
            refresh()
            restored.await()
            if (due() && !busy) runCheck()
            plan()
            (current.value as? UpdateState.Available)?.let { tell(it.update) }
            finished()
        }

    /** An offered version that installs by itself: the job for it. */
    private fun plan() {
        val update = (current.value as? UpdateState.Available)?.update ?: return
        if (chosen.value.installsItself(update)) jobs.install(update.apkSize.toLong())
    }

    /** A notification for [update], once, when the app is closed and the user is the one to update. */
    private fun tell(update: AppUpdate) {
        if (onScreen() || !chosen.value.bannerFor(update) || prefs.notifiedVersion == update.version) return
        if (notices.available(update.version)) prefs.notifiedVersion = update.version
    }

    /** "Check now". */
    fun check() {
        if (busy) return
        scope.launch {
            runCheck()
            plan()
        }
    }

    private suspend fun runCheck() {
        val before = current.value as? UpdateState.Available
        current.value = UpdateState.Checking
        prefs.lastCheck = clock()
        current.value =
            try {
                val update =
                    withContext(io) {
                        val manifest = net.manifest(source)
                        reader.read(manifest, source.apkPrefix, system.installed().versionCode, language()).also {
                            if (it != null) keep(manifest)
                        }
                    }
                if (update == null) UpdateState.UpToDate else UpdateState.Available(update)
            } catch (_: Exception) {
                // An offer from before still stands.
                before ?: UpdateState.Failed(null, Problem.CHECK)
            }
    }

    /** Best effort: without it the offer is gone with the process, until the next check. */
    private fun keep(manifest: ByteArray) {
        runCatching {
            val part = File(kept.path + ".part")
            part.writeBytes(manifest)
            if (!part.renameTo(kept)) part.delete()
        }
    }

    fun later(update: AppUpdate) {
        prefs.laterVersion = update.version
        refresh()
    }

    /** "Close" on what was updated: its notes aren't shown again. */
    fun dismissUpdated() {
        prefs.updatedFrom = 0
        done.value = null
    }

    fun canInstall(): Boolean = system.canInstall()

    /** Downloads, checks and installs [update]. The caller asked first if SSH sessions are open. */
    fun update(update: AppUpdate) {
        if (busy) return
        current.value = UpdateState.Downloading(update, 0f)
        scope.launch { current.value = fetch(update) }
    }

    /**
     * The job that installs the offered version by itself. [finished] says
     * whether to try again later: the app is in use, or the download failed.
     */
    fun installByItself(finished: (again: Boolean) -> Unit): Job =
        scope.launch {
            refresh()
            restored.await()
            val update = (current.value as? UpdateState.Available)?.update
            finished(
                when {
                    busy -> true
                    update == null || !chosen.value.installsItself(update) -> false
                    inUse() -> true
                    else -> !installQuietly(update)
                },
            )
        }

    /** `false` to try again later. Android ends the process when it installs. */
    private suspend fun installQuietly(update: AppUpdate): Boolean {
        val answer = CompletableDeferred<InstallStatus>()
        quiet = answer
        current.value = UpdateState.Downloading(update, 0f)
        try {
            val result = fetch(update) { !inUse() }
            if (result is UpdateState.Available) return false
            if (result is UpdateState.Failed && result.problem == Problem.DOWNLOAD) return false
            if (result is UpdateState.Installing) {
                current.value = result
                if (withTimeoutOrNull(ANSWER_MILLIS) { answer.await() } == InstallStatus.Done) return true
                // Android's question has nobody to answer it.
                withContext(io) { runCatching { system.abandon() } }
            }
            prefs.leftToUser = update.version
            refresh()
            tell(update)
            return true
        } finally {
            quiet = null
            current.value = UpdateState.Available(update)
        }
    }

    /** Downloads and checks [update]'s APK, and hands it to Android if [wanted] still. */
    private suspend fun fetch(update: AppUpdate, wanted: () -> Boolean = { true }): UpdateState =
        try {
            withContext(io) { downloadAndCheck(update, File(folder, "ssh-key-manager-android-${update.version}.apk"), wanted) }
        } catch (stopped: CancellationException) {
            throw stopped
        } catch (_: Exception) {
            UpdateState.Failed(update, Problem.DOWNLOAD)
        } finally {
            withContext(NonCancellable + io) { folder.deleteRecursively() }
        }

    private suspend fun downloadAndCheck(update: AppUpdate, file: File, wanted: () -> Boolean): UpdateState {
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
        currentCoroutineContext().ensureActive()
        if (!wanted()) return UpdateState.Available(update)
        return try {
            prefs.updatedFrom = system.installed().versionCode
            // Android copies the file into its session before this returns.
            system.install(file, update)
            UpdateState.Installing(update)
        } catch (_: Exception) {
            UpdateState.Failed(update, Problem.INSTALL)
        }
    }

    /** Android's answer about the session [Updater.update] handed it. */
    fun onInstallStatus(status: InstallStatus) {
        quiet?.let {
            it.complete(status)
            return
        }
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

        /** How long Android may take to install, or to say it won't, before the update is left to the user. */
        const val ANSWER_MILLIS = 2L * 60 * 1000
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
