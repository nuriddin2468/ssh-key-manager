package dev.sshkeymanager.android.update

import dev.sshkeymanager.android.core.AppUpdate
import java.io.File
import java.io.IOException
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

private const val PACKAGE = "dev.sshkeymanager.android"
private val CERT = "aa".repeat(32)
private val OTHER_CERT = "bb".repeat(32)
private val APK = "the new version's APK".toByteArray()
private val APK_SHA = sha256Hex(APK)

fun offered(
    version: String = "0.12.0",
    code: UInt = 12_000u,
    sha: String = APK_SHA,
    size: Long = APK.size.toLong(),
    cert: String = CERT,
) = AppUpdate(
    version = version,
    versionCode = code,
    apkUrl = "${UpdateSource.RELEASE.apkPrefix}v$version/ssh-key-manager-android-$version.apk",
    apkSize = size.toULong(),
    apkSha256 = sha,
    certificateSha256 = cert,
    releases = emptyList(),
)

class FakePrefs : UpdatePrefs {
    override var autoCheck = true
    override var lastCheck = 0L
    override var laterVersion: String? = null
}

/** Serves [apk] for every APK and [manifest] (or its failure) for the manifest. */
class FakeNet(var apk: ByteArray = APK) : UpdateNet {
    var manifestFails = false
    var manifests = 0
    var downloaded: File? = null

    override fun manifest(source: UpdateSource): ByteArray {
        manifests++
        if (manifestFails) throw IOException("offline")
        return "{}".toByteArray()
    }

    override fun apk(url: String, source: UpdateSource, size: Long, file: File, progress: (Float) -> Unit): String {
        file.writeBytes(apk)
        downloaded = file
        progress(1f)
        return sha256Hex(apk)
    }
}

class FakeSystem(
    var installedApp: ApkFacts = ApkFacts(PACKAGE, 11_000, listOf(CERT)),
    var archived: ApkFacts? = ApkFacts(PACKAGE, 12_000, listOf(CERT)),
) : UpdateSystem {
    var allowed = true
    val installs = mutableListOf<File>()
    var existedWhenInstalled = false

    override fun installed() = installedApp

    override fun archive(file: File) = archived

    override fun canInstall() = allowed

    override fun install(file: File, update: AppUpdate) {
        existedWhenInstalled = file.exists()
        installs += file
    }

    var abandoned = 0

    override fun abandon() {
        abandoned++
    }
}

@OptIn(ExperimentalCoroutinesApi::class)
class UpdaterTest {
    @get:Rule val temp = TemporaryFolder()

    private val dispatcher = UnconfinedTestDispatcher()
    private val prefs = FakePrefs()
    private val net = FakeNet()
    private val system = FakeSystem()
    private var now = 10 * Updater.DAY_MILLIS
    private var answer: AppUpdate? = offered()
    private val folder by lazy { File(temp.root, "update") }

    private val updater by lazy {
        Updater(
            source = UpdateSource.RELEASE,
            reader = { _, _, installed, _ -> answer?.takeIf { it.versionCode.toLong() > installed } },
            net = net,
            system = system,
            prefs = prefs,
            folder = folder,
            language = { "en" },
            clock = { now },
            scope = TestScope(dispatcher),
            io = dispatcher,
        )
    }

    @Test
    fun checksOnceADayWhileOn() {
        updater.onForeground()
        assertEquals(1, net.manifests)
        assertEquals(now, prefs.lastCheck)
        now += Updater.DAY_MILLIS - 1
        updater.onForeground()
        assertEquals(1, net.manifests)
        now += 1
        updater.onForeground()
        assertEquals(2, net.manifests)
    }

    @Test
    fun checksAgainWhenTheClockWentBack() {
        prefs.lastCheck = now + 1000
        updater.onForeground()
        assertEquals(1, net.manifests)
    }

    @Test
    fun doesNotCheckByItselfWhenOff() {
        prefs.autoCheck = false
        updater.onForeground()
        assertEquals(0, net.manifests)
        // "Check now" still does.
        updater.check()
        assertEquals(1, net.manifests)
    }

    @Test
    fun offersANewerVersion() {
        updater.check()
        assertEquals(UpdateState.Available(offered()), updater.state.value)
        assertTrue(updater.bannerFor(offered()))
    }

    @Test
    fun upToDateWhenNothingIsNewer() {
        answer = null
        updater.check()
        assertEquals(UpdateState.UpToDate, updater.state.value)
    }

    @Test
    fun aFailedCheckSaysSo() {
        net.manifestFails = true
        updater.check()
        assertEquals(UpdateState.Failed(null, Problem.CHECK), updater.state.value)
    }

    @Test
    fun laterHidesTheBannerForThatVersionOnly() {
        updater.check()
        updater.later(offered())
        assertFalse(updater.bannerFor(offered()))
        assertTrue(updater.bannerFor(offered(version = "0.12.1", code = 12_001u)))
    }

    @Test
    fun installsACheckedUpdateAndDeletesTheFile() {
        updater.update(offered())
        assertEquals(UpdateState.Installing(offered()), updater.state.value)
        assertEquals(1, system.installs.size)
        assertTrue(system.existedWhenInstalled)
        assertFalse(folder.exists())
    }

    @Test
    fun refusesAnotherChecksum() {
        net.apk = "something else".toByteArray()
        updater.update(offered(size = net.apk.size.toLong()))
        assertRefused(Refusal.CHECKSUM)
    }

    @Test
    fun refusesAnotherSize() {
        updater.update(offered(size = APK.size + 1L))
        assertRefused(Refusal.CHECKSUM)
    }

    @Test
    fun refusesAnotherSigningCertificate() {
        system.archived = ApkFacts(PACKAGE, 12_000, listOf(OTHER_CERT))
        updater.update(offered())
        assertRefused(Refusal.CERTIFICATE)
    }

    @Test
    fun refusesAManifestNamingAnotherCertificate() {
        updater.update(offered(cert = OTHER_CERT))
        assertRefused(Refusal.CERTIFICATE)
    }

    @Test
    fun refusesAnOlderOrSameVersion() {
        system.installedApp = ApkFacts(PACKAGE, 12_000, listOf(CERT))
        updater.update(offered())
        assertRefused(Refusal.VERSION)
    }

    @Test
    fun refusesWhatAndroidCannotRead() {
        system.archived = null
        updater.update(offered())
        assertRefused(Refusal.NOT_AN_APK)
    }

    @Test
    fun androidsAnswers() {
        updater.update(offered())
        updater.onInstallStatus(InstallStatus.Cancelled)
        assertEquals(UpdateState.Available(offered()), updater.state.value)
        updater.update(offered())
        updater.onInstallStatus(InstallStatus.Failed)
        assertEquals(UpdateState.Failed(offered(), Problem.INSTALL), updater.state.value)
        updater.dismissFailure()
        assertEquals(UpdateState.Available(offered()), updater.state.value)
    }

    @Test
    fun cancellingAnInstallWhoseQuestionWasLeft() {
        // Handed to Android, whose question the user left (Home, recents):
        // no answer comes.
        updater.update(offered())
        updater.cancelInstall()
        assertEquals(UpdateState.Available(offered()), updater.state.value)
        assertEquals(1, system.abandoned)
        // The answer abandoning brings changes nothing.
        updater.onInstallStatus(InstallStatus.Cancelled)
        updater.onInstallStatus(InstallStatus.Failed)
        assertEquals(UpdateState.Available(offered()), updater.state.value)
        // Update works again, and so does "Check now".
        updater.update(offered())
        assertEquals(UpdateState.Installing(offered()), updater.state.value)
        assertEquals(2, system.installs.size)
        updater.cancelInstall()
        updater.check()
        assertEquals(UpdateState.Available(offered()), updater.state.value)
        assertEquals(now, prefs.lastCheck)
    }

    @Test
    fun cancelInstallOnlyWhileInstalling() {
        updater.check()
        updater.cancelInstall()
        assertEquals(UpdateState.Available(offered()), updater.state.value)
        assertEquals(0, system.abandoned)
    }

    @Test
    fun ignoresAnswersWhenNotInstalling() {
        updater.check()
        updater.onInstallStatus(InstallStatus.Failed)
        assertEquals(UpdateState.Available(offered()), updater.state.value)
    }

    private fun assertRefused(refusal: Refusal) {
        val state = updater.state.value as UpdateState.Failed
        assertEquals(Problem.REFUSED, state.problem)
        assertEquals(refusal, state.refusal)
        assertTrue(system.installs.isEmpty())
        assertFalse(folder.exists())
    }
}

class RefusalTest {
    private val installed = ApkFacts(PACKAGE, 11_000, listOf(CERT))
    private val good = ApkFacts(PACKAGE, 12_000, listOf(CERT))

    @Test
    fun acceptsTheOfferedUpdate() = assertNull(refusal(offered(), APK_SHA, good, installed))

    @Test
    fun refusals() {
        assertEquals(Refusal.CHECKSUM, refusal(offered(), "00".repeat(32), good, installed))
        assertEquals(Refusal.NOT_AN_APK, refusal(offered(), APK_SHA, null, installed))
        assertEquals(Refusal.OTHER_APP, refusal(offered(), APK_SHA, good.copy(packageName = "com.example"), installed))
        // Not the version the manifest offered.
        assertEquals(Refusal.VERSION, refusal(offered(), APK_SHA, good.copy(versionCode = 12_001), installed))
        // The same as installed, or older.
        assertEquals(Refusal.VERSION, refusal(offered(), APK_SHA, good, installed.copy(versionCode = 12_000)))
        assertEquals(Refusal.CERTIFICATE, refusal(offered(), APK_SHA, good.copy(signers = listOf(OTHER_CERT)), installed))
        assertEquals(Refusal.CERTIFICATE, refusal(offered(), APK_SHA, good.copy(signers = listOf(CERT, OTHER_CERT)), installed))
        assertEquals(Refusal.CERTIFICATE, refusal(offered(), APK_SHA, good.copy(signers = emptyList()), installed))
        assertEquals(Refusal.CERTIFICATE, refusal(offered(cert = OTHER_CERT), APK_SHA, good, installed))
        // An installed app with several signers (or none) is never updated this way.
        assertEquals(Refusal.CERTIFICATE, refusal(offered(), APK_SHA, good, installed.copy(signers = listOf(CERT, CERT))))
        assertEquals(Refusal.CERTIFICATE, refusal(offered(), APK_SHA, good, installed.copy(signers = emptyList())))
    }
}
