package dev.sshkeymanager.android.autofill

import android.app.assist.AssistStructure
import android.content.pm.PackageManager
import android.content.pm.Signature
import android.os.Build
import android.view.View
import android.view.autofill.AutofillId
import dev.sshkeymanager.android.core.FillRequester
import java.security.MessageDigest

/** The screen's views as the finder reads them; the text in them is never read. */
fun AssistStructure.formNodes(): List<FormNode<AutofillId>> =
    (0 until windowNodeCount).map { getWindowNodeAt(it).rootViewNode.formNode() }

private fun AssistStructure.ViewNode.formNode(): FormNode<AutofillId> =
    FormNode(
        id = autofillId,
        hints = autofillHints?.toList().orEmpty(),
        htmlTag = htmlInfo?.tag,
        htmlAttributes =
            htmlInfo?.attributes?.mapNotNull { pair ->
                val name = pair.first ?: return@mapNotNull null
                name to pair.second.orEmpty()
            }?.toMap().orEmpty(),
        inputType = inputType,
        idEntry = idEntry,
        hint = hint,
        isText = autofillType == View.AUTOFILL_TYPE_TEXT,
        visible = visibility == View.VISIBLE,
        importance =
            when (importantForAutofill) {
                View.IMPORTANT_FOR_AUTOFILL_YES -> Importance.YES
                View.IMPORTANT_FOR_AUTOFILL_NO -> Importance.NO
                View.IMPORTANT_FOR_AUTOFILL_YES_EXCLUDE_DESCENDANTS -> Importance.YES_EXCLUDE_DESCENDANTS
                View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS -> Importance.NO_EXCLUDE_DESCENDANTS
                else -> Importance.AUTO
            },
        focused = isFocused,
        webDomain = webDomain,
        webScheme = webScheme,
        children = (0 until childCount).map { getChildAt(it).formNode() },
    )

/**
 * Who asks to fill: the package Android vouches for (the activity with the
 * fields) and the certificates it is signed with, read from the system each
 * time, and the web page the fields report. The core decides what to
 * believe of it.
 */
class Requesters(private val packages: PackageManager) {
    fun of(packageName: String, webDomain: String?, webScheme: String?): FillRequester {
        val (signers, past) = signatures(packageName)
        return FillRequester(
            packageName = packageName,
            signers = signers,
            pastSigners = past,
            webDomain = webDomain,
            webScheme = webScheme,
        )
    }

    /** SHA-256 of the certificates it is signed with now, and of those its key rotation replaced. */
    private fun signatures(packageName: String): Pair<List<String>, List<String>> {
        val info =
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    packages.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong()))
                } else {
                    packages.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
                }
            } catch (_: PackageManager.NameNotFoundException) {
                return emptyList<String>() to emptyList()
            }
        val signing = info.signingInfo ?: return emptyList<String>() to emptyList()
        val current = signing.apkContentsSigners.orEmpty().map(::sha256)
        val history =
            if (signing.hasMultipleSigners()) emptyList() else signing.signingCertificateHistory.orEmpty().map(::sha256)
        return current to (history - current.toSet())
    }

    private fun sha256(signature: Signature): String =
        MessageDigest.getInstance("SHA-256").digest(signature.toByteArray()).joinToString("") { "%02x".format(it) }
}
