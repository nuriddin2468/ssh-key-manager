package dev.sshkeymanager.android.ui

import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.runtime.remember

/**
 * The one snackbar of the open vault's screens: what a screen tells, and
 * what an automatic sync tells on whichever screen is in front. Only the
 * top screen is shown, so one host shows it, inside that screen's Scaffold
 * (a floating button moves up for it); it stays through navigation.
 */
val LocalAppSnackbar = compositionLocalOf<SnackbarHostState?> { null }

/** The app's snackbar, or one of a screen's own where there is none (a screen shown alone, in tests). */
@Composable
fun rememberAppSnackbar(): SnackbarHostState = LocalAppSnackbar.current ?: remember { SnackbarHostState() }

/** A Scaffold's `snackbarHost` for a screen that tells nothing of its own. */
@Composable
fun AppSnackbarHost() {
    SnackbarHost(rememberAppSnackbar())
}
