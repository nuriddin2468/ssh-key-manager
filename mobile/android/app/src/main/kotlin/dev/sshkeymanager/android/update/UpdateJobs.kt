package dev.sshkeymanager.android.update

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import dev.sshkeymanager.android.MainActivity
import dev.sshkeymanager.android.R
import dev.sshkeymanager.android.SshkmApplication
import dev.sshkeymanager.android.vault.Prefs
import kotlinx.coroutines.Job

/** Job ids are the whole app's: 1 and 2 are vault/Deadlines.kt's. */
private const val DAILY = 3
private const val INSTALL = 4

/** [UpdateJobs] through JobScheduler; both jobs outlive a restart of the phone. */
class SystemUpdateJobs(private val context: Context) : UpdateJobs {
    private val scheduler: JobScheduler? = context.getSystemService(JobScheduler::class.java)

    override fun daily(on: Boolean) {
        if (!on) {
            scheduler?.cancel(DAILY)
            return
        }
        // Planning a job again starts its period anew.
        if (scheduler?.getPendingJob(DAILY) != null) return
        scheduler?.schedule(
            job(DAILY)
                .setPeriodic(Updater.DAY_MILLIS / 2)
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                .build(),
        )
    }

    override fun install(size: Long) {
        // Planning it again would stop one that runs.
        if (scheduler?.getPendingJob(INSTALL) != null) return
        scheduler?.schedule(
            job(INSTALL)
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_UNMETERED)
                .setEstimatedNetworkBytes(size, 0)
                .setRequiresBatteryNotLow(true)
                .setBackoffCriteria(RETRY_MILLIS, JobInfo.BACKOFF_POLICY_LINEAR)
                .build(),
        )
    }

    override fun cancelInstall() {
        scheduler?.cancel(INSTALL)
    }

    private fun job(id: Int) = JobInfo.Builder(id, ComponentName(context, UpdateJobService::class.java)).setPersisted(true)

    private companion object {
        /** While the app is in use, or GitHub can't be reached. */
        const val RETRY_MILLIS = 30L * 60 * 1000
    }
}

/** Runs the [Updater]'s jobs. */
class UpdateJobService : JobService() {
    private var install: Job? = null

    override fun onStartJob(params: JobParameters): Boolean {
        val updates = (application as SshkmApplication).graph.updates
        when (params.jobId) {
            DAILY -> updates.daily { jobFinished(params, false) }
            INSTALL -> install = updates.installByItself { again -> jobFinished(params, again) }
            else -> return false
        }
        return true
    }

    /** The Wi-Fi is gone, say: an install starts over later, a check comes again by itself. */
    override fun onStopJob(params: JobParameters): Boolean {
        if (params.jobId != INSTALL) return false
        install?.cancel()
        return true
    }
}

/** This app was updated: its jobs stay planned, and what told of the update goes. */
class UpdatedReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_MY_PACKAGE_REPLACED) return
        SystemUpdateNotices(context).clear()
        SystemUpdateJobs(context).run {
            cancelInstall()
            daily(Prefs(context).autoCheck)
        }
    }
}

/** [UpdateNotices] in a channel of their own, without a sound. */
class SystemUpdateNotices(private val context: Context) : UpdateNotices {
    private val manager: NotificationManager? = context.getSystemService(NotificationManager::class.java)

    override fun available(version: String): Boolean {
        val manager = manager ?: return false
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL, context.getString(R.string.settings_updates), NotificationManager.IMPORTANCE_LOW).apply {
                description = context.getString(R.string.update_channel_description)
            },
        )
        val allowed = manager.areNotificationsEnabled() && manager.getNotificationChannel(CHANNEL)?.importance != NotificationManager.IMPORTANCE_NONE
        if (!allowed) return false
        val open =
            PendingIntent.getActivity(
                context,
                2,
                Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
        manager.notify(
            NOTIFICATION_ID,
            Notification
                .Builder(context, CHANNEL)
                .setSmallIcon(R.drawable.ic_update)
                .setContentTitle(context.getString(R.string.update_available, version))
                .setContentText(context.getString(R.string.update_notification_body))
                .setContentIntent(open)
                .setAutoCancel(true)
                .setCategory(Notification.CATEGORY_RECOMMENDATION)
                .setVisibility(Notification.VISIBILITY_PUBLIC)
                .build(),
        )
        return true
    }

    override fun clear() {
        manager?.cancel(NOTIFICATION_ID)
    }

    private companion object {
        const val CHANNEL = "updates"

        /** 1 is the open sessions' (terminal/TerminalService.kt). */
        const val NOTIFICATION_ID = 2
    }
}
