package dev.sshkeymanager.android.autofill

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.IntentSender
import android.graphics.drawable.Icon
import android.os.Build
import android.service.autofill.Dataset
import android.service.autofill.Field
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.InlinePresentation
import android.service.autofill.Presentations
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import android.widget.inline.InlinePresentationSpec
import androidx.annotation.RequiresApi
import androidx.autofill.inline.UiVersions
import androidx.autofill.inline.v1.InlineSuggestionUi
import dev.sshkeymanager.android.MainActivity
import dev.sshkeymanager.android.R
import dev.sshkeymanager.android.core.AppTrust
import dev.sshkeymanager.android.core.FillMatches
import dev.sshkeymanager.android.core.FillTarget
import java.util.concurrent.atomic.AtomicInteger

/**
 * The suggestions the service answers with. Each shows a title and a user
 * name, never a secret, and carries no value: picking one opens
 * [AutofillActivity], which fills that one login. In the dropdown under the
 * field, and in the keyboard's suggestion strip on Android 11 and newer when
 * the keyboard asks for them.
 */
class Datasets(
    private val context: Context,
    private val request: FillRequest,
    private val form: LoginForm<AutofillId>,
    private val packageName: String,
    /** Offer the keyboard's suggestion strip when it asks; off, the dropdown always. */
    inline: Boolean = true,
) {
    private val inlineSpecs: List<InlinePresentationSpec> =
        if (inline && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            request.inlineSuggestionsRequest?.let { inline ->
                inline.inlinePresentationSpecs.take(inline.maxSuggestionCount.coerceAtLeast(0))
            }.orEmpty()
        } else {
            emptyList()
        }

    /** The vault is locked: one suggestion that unlocks it. */
    fun locked(): FillResponse =
        response(
            listOf(
                Item(
                    title = context.getString(R.string.autofill_locked_title),
                    subtitle = context.getString(R.string.autofill_locked_subtitle),
                    launch = launch(FillLaunch.Mode.UNLOCK, null),
                ),
            ),
        )

    /** The logins that fit, then search; or why nothing is filled into this app. */
    fun offers(matches: FillMatches): FillResponse {
        val target = matches.target
        if (target is FillTarget.App && target.trust in REFUSED) {
            return response(
                listOf(
                    Item(
                        title = context.getString(R.string.autofill_refused_title),
                        subtitle = context.getString(R.string.autofill_refused_subtitle),
                        launch = launch(FillLaunch.Mode.SEARCH, null),
                    ),
                ),
            )
        }
        val logins =
            matches.offers.map { offer ->
                Item(
                    title = offer.title.ifBlank { context.getString(R.string.autofill_untitled) },
                    subtitle = offer.username.ifBlank { null },
                    launch = launch(FillLaunch.Mode.LOGIN, offer.id),
                )
            }
        val search =
            Item(
                title = context.getString(R.string.autofill_search_title),
                subtitle = context.getString(R.string.app_name),
                launch = launch(FillLaunch.Mode.SEARCH, null),
            )
        return response(logins + search)
    }

    private class Item(val title: String, val subtitle: String?, val launch: FillLaunch)

    private fun launch(mode: FillLaunch.Mode, loginId: String?) =
        FillLaunch(mode, loginId, packageName, form.webDomain, form.webScheme, form.username, form.password)

    private fun response(items: List<Item>): FillResponse {
        // In the keyboard: as many as it takes, the last item (search) always.
        val inline =
            when {
                inlineSpecs.isEmpty() -> emptyList()
                items.size <= inlineSpecs.size -> items.indices.toList()
                else -> (0 until inlineSpecs.size - 1) + items.lastIndex
            }
        val builder = FillResponse.Builder()
        items.forEachIndexed { index, item ->
            val spec = inline.indexOf(index).takeIf { it >= 0 }?.let { inlineSpecs[it] }
            builder.addDataset(dataset(item, spec))
        }
        return builder.build()
    }

    private fun dataset(item: Item, spec: InlinePresentationSpec?): Dataset {
        val menu = menuPresentation(context, item.title, item.subtitle)
        val inline =
            if (spec != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                inlinePresentation(spec, item.title, item.subtitle)
            } else {
                null
            }
        val sender = sender(item.launch)
        val ids = listOfNotNull(form.username, form.password)
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val presentations =
                Presentations.Builder().setMenuPresentation(menu).apply { inline?.let(::setInlinePresentation) }.build()
            Dataset.Builder(presentations)
                .apply { ids.forEach { setField(it, null) } }
                .setAuthentication(sender)
                .build()
        } else {
            @Suppress("DEPRECATION")
            Dataset.Builder(menu)
                .apply {
                    if (inline != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) setInlinePresentation(inline)
                    ids.forEach { setValue(it, null) }
                }.setAuthentication(sender)
                .build()
        }
    }

    /** Opens [AutofillActivity]: immutable, and each suggestion its own. */
    private fun sender(launch: FillLaunch): IntentSender =
        PendingIntent
            .getActivity(
                context,
                requestCodes.incrementAndGet(),
                launch.intent(context),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_CANCEL_CURRENT,
            ).intentSender

    // `Content.getSlice()` is how androidx.autofill's own documentation hands
    // the suggestion to InlinePresentation, but it carries @RestrictTo.
    @SuppressLint("RestrictedApi")
    @RequiresApi(Build.VERSION_CODES.R)
    private fun inlinePresentation(spec: InlinePresentationSpec, title: String, subtitle: String?): InlinePresentation? {
        if (!UiVersions.getVersions(spec.style).contains(UiVersions.INLINE_UI_VERSION_1)) return null
        // A long press on the suggestion opens the app.
        val attribution =
            PendingIntent.getActivity(
                context,
                ATTRIBUTION_REQUEST,
                Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                PendingIntent.FLAG_IMMUTABLE,
            )
        val content =
            InlineSuggestionUi
                .newContentBuilder(attribution)
                .setTitle(title)
                .apply { subtitle?.let(::setSubtitle) }
                .setStartIcon(Icon.createWithResource(context, R.drawable.ic_autofill_key))
                .setContentDescription(listOfNotNull(title, subtitle).joinToString(", "))
                .build()
        return InlinePresentation(content.slice, spec, false)
    }

    companion object {
        private val REFUSED = setOf(AppTrust.CHANGED, AppTrust.UNVERIFIED)
        private const val ATTRIBUTION_REQUEST = 0

        /** Every suggestion's `PendingIntent` gets a request code of its own, so none replaces another. */
        private val requestCodes = AtomicInteger(ATTRIBUTION_REQUEST)

        /** A suggestion as the dropdown shows it: a key, the title, the user name. */
        fun menuPresentation(context: Context, title: String, subtitle: String?): RemoteViews =
            RemoteViews(context.packageName, R.layout.autofill_item).apply {
                setTextViewText(R.id.autofill_title, title)
                if (subtitle != null) {
                    setTextViewText(R.id.autofill_subtitle, subtitle)
                } else {
                    setViewVisibility(R.id.autofill_subtitle, android.view.View.GONE)
                }
                setContentDescription(R.id.autofill_item, listOfNotNull(title, subtitle).joinToString(", "))
            }

        /**
         * The picked login's values for the fields: the user name, and the
         * password when there is a password field. `null` when there is
         * nothing to put in them.
         */
        fun filled(context: Context, launch: FillLaunch, title: String, username: String, password: String?): Dataset? {
            val values =
                listOfNotNull(
                    launch.usernameId?.takeIf { username.isNotEmpty() }?.let { it to username },
                    launch.passwordId?.let { id -> password?.takeIf { it.isNotEmpty() }?.let { id to it } },
                )
            if (values.isEmpty()) return null
            val menu = menuPresentation(context, title, username.ifEmpty { null })
            return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                Dataset.Builder(Presentations.Builder().setMenuPresentation(menu).build())
                    .apply {
                        values.forEach { (id, value) ->
                            setField(id, Field.Builder().setValue(AutofillValue.forText(value)).build())
                        }
                    }.build()
            } else {
                @Suppress("DEPRECATION")
                Dataset.Builder(menu)
                    .apply { values.forEach { (id, value) -> setValue(id, AutofillValue.forText(value)) } }
                    .build()
            }
        }
    }
}
