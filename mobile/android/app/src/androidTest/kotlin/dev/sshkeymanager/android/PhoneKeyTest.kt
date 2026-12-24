package dev.sshkeymanager.android

import android.app.KeyguardManager
import android.os.Build
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import dev.sshkeymanager.android.biometric.KeyGoneException
import dev.sshkeymanager.android.biometric.PromptText
import dev.sshkeymanager.android.core.sshKeyFingerprint
import dev.sshkeymanager.android.core.sshPublicKeyFromSpki
import dev.sshkeymanager.android.device.OldSshKey
import dev.sshkeymanager.android.device.StartOver
import dev.sshkeymanager.android.terminal.KeystorePhoneKeys
import dev.sshkeymanager.android.terminal.PhoneKeyState
import dev.sshkeymanager.android.terminal.SystemKeyPrompter
import java.io.File
import java.security.KeyFactory
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.SignatureException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The phone's SSH key in Keystore, on the device. Needs a screen lock; the
 * signing test types its PIN into the system's prompt: 1234, as on the test
 * emulator, or the `pin` instrumentation argument.
 */
@RunWith(AndroidJUnit4::class)
class PhoneKeyTest {
    private val app get() = InstrumentationRegistry.getInstrumentation().targetContext
    private val old get() = File(app.cacheDir, "ssh-key.old")
    private val keys get() = KeystorePhoneKeys(app, OldSshKey(old, File(app.cacheDir, "vault.deleting")))
    private val pin get() = InstrumentationRegistry.getArguments().getString("pin") ?: "1234"

    @Before
    fun aScreenLock() {
        assumeTrue("needs a screen lock", app.getSystemService(KeyguardManager::class.java).isDeviceSecure)
        keys.delete()
    }

    @After
    fun noKeyLeft() = keys.delete()

    private fun privateKey(): PrivateKey =
        KeyStore.getInstance(KeystorePhoneKeys.KEYSTORE).apply { load(null) }.getKey(KeystorePhoneKeys.ALIAS, null) as PrivateKey

    @Test
    fun theKeyIsMadeOnceAsP256NeverExportableAndForEveryUse() {
        assertEquals(PhoneKeyState.NotMade, keys.state())
        val ready = keys.create() as PhoneKeyState.Ready
        assertEquals(ready, keys.create())
        assertTrue(ready.publicKey.startsWith("ecdsa-sha2-nistp256 "))
        assertEquals(sshKeyFingerprint(ready.publicKey), ready.fingerprint)

        val key = privateKey()
        // The private half never comes out.
        assertNull(key.encoded)
        val info = KeyFactory.getInstance(key.algorithm, KeystorePhoneKeys.KEYSTORE).getKeySpec(key, KeyInfo::class.java)
        assertEquals(256, info.keySize)
        assertEquals(KeyProperties.PURPOSE_SIGN, info.purposes)
        assertTrue(info.isUserAuthenticationRequired)
        // Already on servers: a new fingerprint doesn't drop it.
        assertFalse(info.isInvalidatedByBiometricEnrollment)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            assertEquals(0, info.userAuthenticationValidityDurationSeconds)
            assertEquals(
                KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL,
                info.userAuthenticationType,
            )
        }
        val certificate = KeyStore.getInstance(KeystorePhoneKeys.KEYSTORE).apply { load(null) }.getCertificate(KeystorePhoneKeys.ALIAS)
        // Type and key as OpenSSH writes them; the comment is the phone's name.
        val (type, blob) = ready.publicKey.split(' ')
        assertEquals("$type $blob x", sshPublicKeyFromSpki(certificate.publicKey.encoded, "x"))
    }

    @Test
    fun aKeyFromBeforeAStartOverSignsNothingAndIsReplaced() {
        val before = keys.create() as PhoneKeyState.Ready
        old.createNewFile()
        assertEquals(PhoneKeyState.NotMade, keys.state())
        try {
            keys.signature()
            fail("signed with the old key")
        } catch (_: KeyGoneException) {
            // Nothing signs with it any more.
        }
        val after = keys.create() as PhoneKeyState.Ready
        assertNotEquals(before.publicKey, after.publicKey)
        assertFalse(old.exists())
        assertEquals(after, keys.state())
        // On its own, at the app's start.
        StartOver.forgetSshKey()
        assertEquals(PhoneKeyState.NotMade, keys.state())
    }

    @Test
    fun itSignsNothingWithoutTheUser() {
        keys.create()
        val signature = keys.signature()
        signature.update("data".toByteArray())
        try {
            signature.sign()
            fail("signed without the user")
        } catch (_: SignatureException) {
            // Keystore refuses until the prompt authorized this operation.
        }
    }

    @Test
    fun theScreenLockConfirmsOneSignatureThatVerifies() {
        assumeTrue("the screen lock in the prompt needs Android 11", Build.VERSION.SDK_INT >= Build.VERSION_CODES.R)
        keys.create()
        val data = "session id and the server's request".toByteArray()
        val signed = CompletableDeferred<ByteArray>()
        val scenario = ActivityScenario.launch(MainActivity::class.java)
        try {
            scenario.onActivity { activity ->
                CoroutineScope(Dispatchers.Main).launch {
                    runCatching {
                        val authorized = SystemKeyPrompter(activity).authorize(keys.signature(), PromptText("Sign in to box", null, "Cancel"))
                        authorized.update(data)
                        authorized.sign()
                    }.fold(signed::complete, signed::completeExceptionally)
                }
            }
            val device = UiDevice.getInstance(InstrumentationRegistry.getInstrumentation())
            device.wait(Until.findObject(By.text("Sign in to box")), 10_000)
            device.findObject(By.res("com.android.systemui", "button_use_credential"))?.click()
            device.wait(Until.findObject(By.res("com.android.systemui", "lockPassword")), 10_000)
            device.executeShellCommand("input text $pin")
            device.executeShellCommand("input keyevent KEYCODE_ENTER")
            val signature = runBlocking { withTimeout(20_000) { signed.await() } }
            val verify = Signature.getInstance("SHA256withECDSA").apply { initVerify(KeyStore.getInstance(KeystorePhoneKeys.KEYSTORE).apply { load(null) }.getCertificate(KeystorePhoneKeys.ALIAS).publicKey) }
            verify.update(data)
            assertTrue(verify.verify(signature))
        } finally {
            scenario.close()
        }
    }
}
