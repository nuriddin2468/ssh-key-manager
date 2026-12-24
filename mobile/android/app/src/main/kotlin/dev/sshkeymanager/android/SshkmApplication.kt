package dev.sshkeymanager.android

import android.app.Activity
import android.app.Application
import android.os.Bundle
import android.view.WindowManager
import androidx.annotation.VisibleForTesting

/**
 * Makes every activity's window secure before it is created: no screenshots,
 * no screen recording, and a blank card in Recents. Dialogs and pop-ups
 * Compose opens inherit it from their activity's window.
 *
 * Holds the [AppGraph], and tells the vault when the app comes on screen and
 * leaves it, for locking after a while away, and automatic syncs, which run
 * only while [MainActivity] is on screen.
 */
class SshkmApplication : Application() {
    private var current: AppGraph? = null

    /** Made on first use, so a deadline job that starts the process gets one too. */
    @get:Synchronized @set:VisibleForTesting @set:Synchronized
    var graph: AppGraph
        get() = current ?: AppGraph(this).also { current = it }
        set(value) {
            current = value
        }

    /**
     * The graph if this process has made it already. `null` in a process
     * just started, where the vault is locked: autofill answers then
     * without loading the core, which takes longer than Android waits.
     */
    val graphIfMade: AppGraph?
        @Synchronized get() = current

    /** Whether any of the app's screens is started. Read from other threads too. */
    @Volatile
    var onScreen = false
        private set

    override fun onCreate() {
        super.onCreate()
        registerActivityLifecycleCallbacks(SecureWindows)
        registerActivityLifecycleCallbacks(OnScreen())
    }

    private object SecureWindows : ActivityLifecycleCallbacks {
        override fun onActivityPreCreated(activity: Activity, savedInstanceState: Bundle?) {
            activity.window.setFlags(
                WindowManager.LayoutParams.FLAG_SECURE,
                WindowManager.LayoutParams.FLAG_SECURE,
            )
        }

        override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) = Unit

        override fun onActivityStarted(activity: Activity) = Unit

        override fun onActivityResumed(activity: Activity) = Unit

        override fun onActivityPaused(activity: Activity) = Unit

        override fun onActivityStopped(activity: Activity) = Unit

        override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) = Unit

        override fun onActivityDestroyed(activity: Activity) = Unit
    }

    /**
     * Counts the app's started activities: the app is on screen while there
     * is one. Automatic syncs count only [MainActivity], where what they
     * tell shows: not autofill's activity over another app.
     */
    private inner class OnScreen : ActivityLifecycleCallbacks {
        private var started = 0
        private var main = 0

        override fun onActivityStarted(activity: Activity) {
            onScreen = true
            if (started++ == 0) graph.session.appForeground()
            if (activity is MainActivity && main++ == 0) graph.autoSync.foreground()
        }

        override fun onActivityStopped(activity: Activity) {
            if (--started == 0) {
                onScreen = false
                graph.session.appBackground()
            }
            if (activity is MainActivity && --main == 0) graph.autoSync.background()
        }

        override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) = Unit

        override fun onActivityResumed(activity: Activity) = Unit

        override fun onActivityPaused(activity: Activity) = Unit

        override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) = Unit

        override fun onActivityDestroyed(activity: Activity) = Unit
    }
}
