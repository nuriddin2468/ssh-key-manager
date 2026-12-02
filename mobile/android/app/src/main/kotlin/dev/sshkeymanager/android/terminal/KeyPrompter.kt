package dev.sshkeymanager.android.terminal

import android.app.Activity
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.CancellationSignal
import dev.sshkeymanager.android.biometric.PromptException
import dev.sshkeymanager.android.biometric.PromptText
import java.security.Signature
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/** Confirms one use of the phone's key; tests stand in for it. */
fun interface KeyPrompter {
    /** The signature, now usable once; throws [PromptException]. */
    suspend fun authorize(signature: Signature, text: PromptText): Signature
}

/**
 * The platform's BiometricPrompt for the phone's SSH key, over `activity`:
 * the fingerprint or the screen lock on Android 11 and newer (the system
 * offers both, so no cancel button of the app's own), the fingerprint on
 * Android 10.
 */
class SystemKeyPrompter(private val activity: Activity) : KeyPrompter {
    override suspend fun authorize(signature: Signature, text: PromptText): Signature =
        suspendCancellableCoroutine { continuation ->
            val executor = activity.mainExecutor
            val cancel = CancellationSignal()
            continuation.invokeOnCancellation { cancel.cancel() }
            fun fail(error: PromptException) {
                if (continuation.isActive) continuation.resumeWithException(error)
            }
            val prompt =
                BiometricPrompt
                    .Builder(activity)
                    .setTitle(text.title)
                    .apply { text.subtitle?.let(::setSubtitle) }
                    .setConfirmationRequired(false)
                    .apply {
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                            setAllowedAuthenticators(
                                BiometricManager.Authenticators.BIOMETRIC_STRONG or
                                    BiometricManager.Authenticators.DEVICE_CREDENTIAL,
                            )
                        } else {
                            setNegativeButton(text.cancel, executor) { _, _ ->
                                fail(PromptException(PromptException.Reason.CANCELLED))
                            }
                        }
                    }.build()
            prompt.authenticate(
                BiometricPrompt.CryptoObject(signature),
                cancel,
                executor,
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        val authorized = result.cryptoObject?.signature
                        if (authorized == null) {
                            fail(PromptException(PromptException.Reason.FAILED))
                        } else if (continuation.isActive) {
                            continuation.resume(authorized)
                        }
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence?) {
                        val reason =
                            when (errorCode) {
                                BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED,
                                BiometricPrompt.BIOMETRIC_ERROR_CANCELED,
                                -> PromptException.Reason.CANCELLED
                                BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT,
                                BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT_PERMANENT,
                                -> PromptException.Reason.LOCKED_OUT
                                else -> PromptException.Reason.FAILED
                            }
                        fail(PromptException(reason, errString?.toString()))
                    }
                },
            )
        }
}
