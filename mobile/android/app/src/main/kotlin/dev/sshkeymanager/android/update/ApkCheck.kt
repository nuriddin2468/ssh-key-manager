package dev.sshkeymanager.android.update

import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import dev.sshkeymanager.android.core.AppUpdate
import java.io.File
import java.security.MessageDigest

/** What Android says about an APK, or about the installed app. */
data class ApkFacts(
    val packageName: String,
    val versionCode: Long,
    /** SHA-256 of each certificate that signs its contents, lowercase hex. */
    val signers: List<String>,
)

/** Why a downloaded APK isn't installed. */
enum class Refusal {
    /** Not the SHA-256 the manifest gave. */
    CHECKSUM,

    /** Android can't read it as an APK. */
    NOT_AN_APK,

    /** Another app's package. */
    OTHER_APP,

    /** Not the version the manifest offered, or not newer than the installed one. */
    VERSION,

    /** Not signed by exactly the installed app's certificate, which must be the manifest's too. */
    CERTIFICATE,
}

/**
 * Whether [apk], downloaded for [update] with SHA-256 [sha256], may replace
 * [installed]: the checksum the manifest gave, the same app, the version the
 * manifest offered and newer than the installed one, and one signing
 * certificate, the installed app's, which the manifest names too. Android
 * itself refuses an update signed by another key; this refuses it first, and
 * a manifest that names another certificate (a release signed by a new key,
 * which can't update the app) as well.
 */
fun refusal(update: AppUpdate, sha256: String, apk: ApkFacts?, installed: ApkFacts): Refusal? {
    if (sha256 != update.apkSha256) return Refusal.CHECKSUM
    if (apk == null) return Refusal.NOT_AN_APK
    if (apk.packageName != installed.packageName) return Refusal.OTHER_APP
    if (apk.versionCode != update.versionCode.toLong() || apk.versionCode <= installed.versionCode) return Refusal.VERSION
    val certificate = installed.signers.singleOrNull() ?: return Refusal.CERTIFICATE
    if (apk.signers != listOf(certificate) || certificate != update.certificateSha256) return Refusal.CERTIFICATE
    return null
}

/** What Android reads from the APK at [file]; `null` if it can't. */
fun PackageManager.archiveFacts(file: File): ApkFacts? {
    val info =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            getPackageArchiveInfo(file.path, PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong()))
        } else {
            @Suppress("DEPRECATION")
            getPackageArchiveInfo(file.path, PackageManager.GET_SIGNING_CERTIFICATES)
        }
    return info?.let(::factsOf)
}

/** What Android says about the installed app [packageName]. */
fun PackageManager.installedFacts(packageName: String): ApkFacts {
    val info =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong()))
        } else {
            @Suppress("DEPRECATION")
            getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
        }
    return factsOf(info)
}

private fun factsOf(info: PackageInfo): ApkFacts {
    // The certificates that sign the contents now, not ones it rotated
    // from; none when Android has none to give.
    val signers = info.signingInfo?.apkContentsSigners.orEmpty().map { sha256Hex(it.toByteArray()) }
    return ApkFacts(info.packageName, info.longVersionCode, signers)
}

fun sha256Hex(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes).toHex()

fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }
