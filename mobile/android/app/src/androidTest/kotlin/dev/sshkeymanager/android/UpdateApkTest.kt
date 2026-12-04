package dev.sshkeymanager.android

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import dev.sshkeymanager.android.core.AppUpdate
import dev.sshkeymanager.android.update.Refusal
import dev.sshkeymanager.android.update.archiveFacts
import dev.sshkeymanager.android.update.installedFacts
import dev.sshkeymanager.android.update.refusal
import dev.sshkeymanager.android.update.sha256Hex
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith

/** The update's checks on a real APK: the app's own, as Android reads it from a file. */
@RunWith(AndroidJUnit4::class)
class UpdateApkTest {
    private val app = InstrumentationRegistry.getInstrumentation().targetContext
    private val apk = File(app.applicationInfo.sourceDir)
    private val installed = app.packageManager.installedFacts(app.packageName)

    private fun offering(code: Long, sha: String, cert: String) =
        AppUpdate("0.0.0", code.toUInt(), "", apk.length().toULong(), sha, cert, emptyList())

    @Test
    fun readsTheApkAsAndroidDoes() {
        val facts = app.packageManager.archiveFacts(apk)
        assertEquals(installed, facts)
        assertEquals(1, installed.signers.size)
        assertEquals(64, installed.signers[0].length)
    }

    @Test
    fun acceptsOnlyANewerVersionWithTheSameCertificate() {
        val facts = app.packageManager.archiveFacts(apk)
        val sha = sha256Hex(apk.readBytes())
        val cert = installed.signers[0]
        val offered = offering(installed.versionCode, sha, cert)
        // As if an older version were installed.
        assertNull(refusal(offered, sha, facts, installed.copy(versionCode = installed.versionCode - 1)))
        // The same version as installed.
        assertEquals(Refusal.VERSION, refusal(offered, sha, facts, installed))
        // A manifest naming another certificate.
        val other = offering(installed.versionCode, sha, "00".repeat(32))
        assertEquals(Refusal.CERTIFICATE, refusal(other, sha, facts, installed.copy(versionCode = installed.versionCode - 1)))
        // A changed file.
        val changed = File(app.cacheDir, "changed.apk")
        try {
            apk.copyTo(changed, overwrite = true)
            changed.appendBytes(byteArrayOf(0))
            assertEquals(Refusal.CHECKSUM, refusal(offered, sha256Hex(changed.readBytes()), facts, installed))
        } finally {
            changed.delete()
        }
    }

    @Test
    fun aFileThatIsNotAnApk() {
        val file = File(app.cacheDir, "not.apk")
        try {
            file.writeText("not an APK")
            assertNull(app.packageManager.archiveFacts(file))
        } finally {
            file.delete()
        }
    }
}
