package dev.sshkeymanager.android.update

import android.app.Application
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import androidx.core.net.toUri
import dev.sshkeymanager.android.SshkmApplication
import dev.sshkeymanager.android.core.AppUpdate
import dev.sshkeymanager.android.core.readAppUpdate
import java.io.File

/** The core reads the manifest. */
val CoreManifestReader =
    ManifestReader { manifest, apkPrefix, installedVersionCode, language ->
        readAppUpdate(manifest, apkPrefix, installedVersionCode.coerceIn(0, UInt.MAX_VALUE.toLong()).toUInt(), language)
    }

/**
 * Android's package manager and installer. The APK goes to Android through
 * a [PackageInstaller] session; the answer comes to [InstallReceiver]. From
 * Android 12 on the session asks for no question: the user tapped Update, or
 * turned "Update automatically" on. Android grants that to an app updating
 * itself (UPDATE_PACKAGES_WITHOUT_USER_ACTION), and may still ask.
 */
class AndroidUpdateSystem(private val app: Application) : UpdateSystem {
    override fun installed(): ApkFacts = app.packageManager.installedFacts(app.packageName)

    override fun archive(file: File): ApkFacts? = app.packageManager.archiveFacts(file)

    override val canInstallItself = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S

    override fun canInstall(): Boolean = app.packageManager.canRequestPackageInstalls()

    override fun install(file: File, update: AppUpdate) {
        val installer = app.packageManager.packageInstaller
        val params =
            PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL).apply {
                setAppPackageName(app.packageName)
                setSize(file.length())
                setInstallReason(PackageManager.INSTALL_REASON_USER)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED)
                }
            }
        val id = installer.createSession(params)
        try {
            installer.openSession(id).use { session ->
                file.inputStream().use { input ->
                    session.openWrite("base.apk", 0, file.length()).use { out ->
                        input.copyTo(out)
                        session.fsync(out)
                    }
                }
                // Mutable: the installer adds its answer to it. Only this
                // app's receiver gets it.
                val answer =
                    PendingIntent.getBroadcast(
                        app,
                        id,
                        Intent(app, InstallReceiver::class.java).setPackage(app.packageName),
                        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
                    )
                session.commit(answer.intentSender)
            }
        } catch (failure: Exception) {
            runCatching { installer.abandonSession(id) }
            throw failure
        }
    }

    override fun abandon() {
        val installer = app.packageManager.packageInstaller
        installer.mySessions.forEach { session -> runCatching { installer.abandonSession(session.sessionId) } }
    }

    companion object {
        /** The screen that lets this app install apps, opened from the explanation. */
        fun installSettings(context: Context): Intent =
            Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, "package:${context.packageName}".toUri())
    }
}

/** Android's answers about the update's install session; not exported. */
class InstallReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val status =
            when (intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)) {
                PackageInstaller.STATUS_PENDING_USER_ACTION ->
                    confirmIntent(intent)?.let { InstallStatus.NeedsUser(it) } ?: InstallStatus.Failed
                PackageInstaller.STATUS_SUCCESS -> InstallStatus.Done
                PackageInstaller.STATUS_FAILURE_ABORTED -> InstallStatus.Cancelled
                else -> InstallStatus.Failed
            }
        (context.applicationContext as SshkmApplication).graph.updates.onInstallStatus(status)
    }

    /** The installer's question, only if it is the installer's own. */
    private fun confirmIntent(intent: Intent): Intent? {
        val confirm =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                intent.getParcelableExtra(Intent.EXTRA_INTENT, Intent::class.java)
            } else {
                @Suppress("DEPRECATION")
                intent.getParcelableExtra(Intent.EXTRA_INTENT)
            }
        return confirm?.takeIf { it.action == CONFIRM_INSTALL }
    }

    private companion object {
        /** PackageInstaller.ACTION_CONFIRM_INSTALL, which the SDK hides. */
        const val CONFIRM_INSTALL = "android.content.pm.action.CONFIRM_INSTALL"
    }
}
