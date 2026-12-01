package dev.sshkeymanager.android.terminal

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.os.Build
import android.os.IBinder
import dev.sshkeymanager.android.MainActivity
import dev.sshkeymanager.android.R
import dev.sshkeymanager.android.SshkmApplication

/**
 * Keeps the app's process while SSH sessions are open, so Android doesn't
 * end them when the app leaves the screen, with a notification that says
 * so and can disconnect them all.
 *
 * Its type is `specialUse`: an interactive shell the user opened is none of
 * the types Android names. `dataSync` is for moving data and stops after six
 * hours a day in the background from Android 15; `connectedDevice` is for
 * devices attached to the phone; `remoteMessaging` for messages between a
 * user's devices. The manifest says what the special use is, for Google
 * Play's review.
 *
 * While it runs, it watches the phone's network: when the network the
 * phone uses changes or goes, every session checks its connection, and
 * those that don't answer offer to reconnect.
 */
class TerminalService : Service() {
    private val sessions get() = (application as SshkmApplication).graph.terminals

    private var lastNetwork: Network? = null
    private val networkCallback =
        object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val previous = lastNetwork
                lastNetwork = network
                if (previous != null && previous != network) sessions.networkChanged()
            }

            override fun onLost(network: Network) {
                if (network == lastNetwork) sessions.networkChanged()
            }
        }

    override fun onCreate() {
        super.onCreate()
        getSystemService(ConnectivityManager::class.java)?.registerDefaultNetworkCallback(networkCallback)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            // Asked after the last session ended: stops, unless a session
            // opened since, or a later start is on its way (then startId
            // isn't the last, and that start keeps the service).
            ACTION_STOP -> {
                if (sessions.live.value.isEmpty()) stopSelf(startId)
                return START_NOT_STICKY
            }
            // From the notification: the sessions end, and then the app asks
            // the service to stop.
            ACTION_DISCONNECT_ALL -> {
                sessions.live.value.forEach { it.disconnect() }
                return START_NOT_STICKY
            }
        }
        // A start for the foreground must say so, even if the last session
        // ended meanwhile; then it stops.
        val live = sessions.live.value
        val notification = notification(this, live.map { it.alias })
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
        // Only if no later start is on its way, which would find the service
        // gone before its own startForeground.
        if (live.isEmpty()) stopSelf(startId)
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        runCatching { getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(networkCallback) }
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    companion object {
        private const val CHANNEL = "terminal"
        private const val NOTIFICATION_ID = 1
        private const val ACTION_DISCONNECT_ALL = "dev.sshkeymanager.android.DISCONNECT_ALL"
        private const val ACTION_STOP = "dev.sshkeymanager.android.STOP_TERMINALS"

        /**
         * Follows the open sessions: starts the service for the foreground
         * with the first (the user just opened it, so the app is in front),
         * updates its notification, and after the last asks it to stop.
         * Never stopped from outside: a session that fails within
         * milliseconds could stop a service that hasn't called
         * startForeground yet, and Android then ends the whole process,
         * every other session with it. Each foreground start calls
         * startForeground first; the stop request is a plain start
         * ([ACTION_STOP]) on which the service stops itself.
         */
        fun update(context: Context, live: List<String>, running: Boolean) {
            val intent = Intent(context, TerminalService::class.java)
            when {
                // A plain start, which the app may make while its foreground
                // service runs, and which never asks for startForeground.
                live.isEmpty() -> if (running) runCatching { context.startService(intent.setAction(ACTION_STOP)) }
                // Refused when the app isn't in front (Android 12 and newer):
                // the sessions go on while the process lives.
                !running -> runCatching { context.startForegroundService(intent) }
                else ->
                    context
                        .getSystemService(NotificationManager::class.java)
                        ?.notify(NOTIFICATION_ID, notification(context, live))
            }
        }

        private fun notification(context: Context, live: List<String>): Notification {
            val manager = context.getSystemService(NotificationManager::class.java)
            manager?.createNotificationChannel(
                NotificationChannel(CHANNEL, context.getString(R.string.terminal_channel), NotificationManager.IMPORTANCE_LOW).apply {
                    description = context.getString(R.string.terminal_channel_description)
                    setShowBadge(false)
                },
            )
            val open =
                PendingIntent.getActivity(
                    context,
                    0,
                    Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                )
            val disconnect =
                PendingIntent.getService(
                    context,
                    1,
                    Intent(context, TerminalService::class.java).setAction(ACTION_DISCONNECT_ALL),
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                )
            return Notification
                .Builder(context, CHANNEL)
                .setSmallIcon(R.drawable.ic_terminal)
                .setContentTitle(context.resources.getQuantityString(R.plurals.terminal_notification_title, live.size, live.size))
                // Server names only: what the sessions show stays in the app.
                .setContentText(live.joinToString(", "))
                .setContentIntent(open)
                .setOngoing(true)
                .setCategory(Notification.CATEGORY_SERVICE)
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .setPublicVersion(
                    Notification
                        .Builder(context, CHANNEL)
                        .setSmallIcon(R.drawable.ic_terminal)
                        .setContentTitle(context.getString(R.string.terminal_notification_public))
                        .build(),
                ).addAction(
                    Notification.Action
                        .Builder(null, context.getString(R.string.terminal_disconnect_all), disconnect)
                        .build(),
                ).build()
        }
    }
}
