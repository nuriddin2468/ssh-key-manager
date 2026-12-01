package dev.sshkeymanager.android.autofill

/**
 * A view of the screen that asks for autofill: what finding its login fields
 * needs, never what is typed in them. `Id` is Android's `AutofillId`; tests
 * use plain values.
 */
data class FormNode<Id>(
    val id: Id? = null,
    /** `autofillHints`: `password`, `username`, `emailAddress`… */
    val hints: List<String> = emptyList(),
    /** For a web page's field: the HTML tag and attributes the browser reports. */
    val htmlTag: String? = null,
    val htmlAttributes: Map<String, String> = emptyMap(),
    /** `android.text.InputType` bits. */
    val inputType: Int = 0,
    /** The view's resource name, e.g. `login_password`. */
    val idEntry: String? = null,
    /** The hint shown in the empty field. */
    val hint: String? = null,
    /** Autofill can put text in it (`AUTOFILL_TYPE_TEXT`). */
    val isText: Boolean = false,
    val visible: Boolean = true,
    val importance: Importance = Importance.AUTO,
    val focused: Boolean = false,
    /** Set on the view holding a web page: its domain and scheme, for every view under it. */
    val webDomain: String? = null,
    val webScheme: String? = null,
    val children: List<FormNode<Id>> = emptyList(),
)

/** `importantForAutofill`. */
enum class Importance {
    AUTO,
    YES,

    /** Not this view, but maybe its children. */
    NO,

    /** This view, not its children. */
    YES_EXCLUDE_DESCENDANTS,

    /** Neither this view nor its children. */
    NO_EXCLUDE_DESCENDANTS,
}

/** The login fields found, and the web page they are on, if any. */
data class LoginForm<Id>(
    val username: Id?,
    val password: Id?,
    val webDomain: String?,
    val webScheme: String?,
)

/**
 * Finds the user name and password fields of a screen: by autofill hints
 * first, then by what a web page's fields say (`type`, `autocomplete`), by
 * the keyboard they ask for, and last by their names and hints in English,
 * Russian and Uzbek. A field for a new password (sign-up, change password),
 * a one-time code or a search is never one.
 *
 * Both fields must be on the same web page: a field inside a frame of
 * another domain belongs to that domain, and is dropped if the other field
 * is elsewhere, so one site's password never lands in another's frame.
 */
object FormFinder {
    fun <Id> find(roots: List<FormNode<Id>>): LoginForm<Id>? {
        val fields = mutableListOf<Field<Id>>()
        roots.forEach { collect(it, null, null, fields) }
        val passwords = fields.filter { it.kind == Kind.PASSWORD }
        val password = passwords.firstOrNull { it.node.focused } ?: passwords.firstOrNull()
        val username =
            if (password != null) {
                usernameFor(password, fields)
            } else {
                val names = fields.filter { it.kind == Kind.USERNAME }
                names.firstOrNull { it.node.focused } ?: names.firstOrNull()
            }
        val anchor = password ?: username ?: return null
        return LoginForm(
            username = username?.node?.id,
            password = password?.node?.id,
            webDomain = anchor.webDomain,
            webScheme = anchor.webScheme,
        )
    }

    private class Field<Id>(
        val node: FormNode<Id>,
        val kind: Kind,
        val webDomain: String?,
        val webScheme: String?,
        val order: Int,
    ) {
        fun samePage(other: Field<Id>) = webDomain == other.webDomain && webScheme == other.webScheme
    }

    private enum class Kind { USERNAME, PASSWORD, NEW_PASSWORD, TEXT, NONE }

    private fun <Id> collect(
        node: FormNode<Id>,
        domain: String?,
        scheme: String?,
        into: MutableList<Field<Id>>,
    ) {
        if (node.importance == Importance.NO_EXCLUDE_DESCENDANTS || !node.visible) return
        val webDomain = node.webDomain ?: domain
        // A frame of another page brings its own scheme, or none.
        val webScheme = if (node.webDomain != null) node.webScheme else scheme
        if (node.id != null && node.isText && node.importance != Importance.NO) {
            val kind = classify(node)
            if (kind != Kind.NONE) into += Field(node, kind, webDomain, webScheme, into.size)
        }
        if (node.importance == Importance.YES_EXCLUDE_DESCENDANTS) return
        node.children.forEach { collect(it, webDomain, webScheme, into) }
    }

    /** The user name field for `password`: on its page, a named one before it, else any named one, else the text field just before it. */
    private fun <Id> usernameFor(password: Field<Id>, fields: List<Field<Id>>): Field<Id>? {
        val page = fields.filter { it.samePage(password) && it !== password }
        val named = page.filter { it.kind == Kind.USERNAME }
        return named.firstOrNull { it.node.focused }
            ?: named.lastOrNull { it.order < password.order }
            ?: named.firstOrNull()
            ?: page.lastOrNull { it.kind == Kind.TEXT && it.order < password.order }
    }

    private fun <Id> classify(node: FormNode<Id>): Kind {
        val hints = node.hints.map { it.trim().lowercase() }.filter { it.isNotEmpty() && it != "off" && it != "on" }
        if (hints.isNotEmpty()) {
            return when {
                hints.any { it in NEW_PASSWORD_HINTS } -> Kind.NEW_PASSWORD
                hints.any { it in PASSWORD_HINTS } -> Kind.PASSWORD
                hints.any { it in USERNAME_HINTS } -> Kind.USERNAME
                // A hint for something else: a card, an address, a code.
                else -> Kind.NONE
            }
        }
        if (node.htmlTag != null) {
            html(node)?.let { return it }
        }
        return when (val kind = input(node.inputType)) {
            // A password field named "new password" or "repeat password" is for a new one.
            Kind.PASSWORD -> if (isNew(node, emptyMap())) Kind.NEW_PASSWORD else Kind.PASSWORD
            null -> words(node)
            else -> kind
        }
    }

    /** What a web page's field says about itself; `null` when it says nothing. */
    private fun <Id> html(node: FormNode<Id>): Kind? {
        if (!node.htmlTag.equals("input", ignoreCase = true)) return Kind.NONE
        val attributes = node.htmlAttributes.mapKeys { it.key.lowercase() }
        val autocomplete = attributes["autocomplete"].orEmpty().lowercase().split(' ').filter { it.isNotEmpty() }
        when {
            "new-password" in autocomplete -> return Kind.NEW_PASSWORD
            "current-password" in autocomplete -> return Kind.PASSWORD
            "one-time-code" in autocomplete -> return Kind.NONE
            "username" in autocomplete || "email" in autocomplete -> return Kind.USERNAME
        }
        return when (attributes["type"]?.trim()?.lowercase()) {
            "password" -> if (isNew(node, attributes)) Kind.NEW_PASSWORD else Kind.PASSWORD
            "email" -> Kind.USERNAME
            null, "", "text", "tel" -> null
            else -> Kind.NONE
        }
    }

    /** What the keyboard a field asks for says; `null` when nothing. */
    private fun input(type: Int): Kind? {
        val variation = type and TYPE_MASK_VARIATION
        return when (type and TYPE_MASK_CLASS) {
            TYPE_CLASS_TEXT ->
                when (variation) {
                    TEXT_PASSWORD, TEXT_WEB_PASSWORD, TEXT_VISIBLE_PASSWORD -> Kind.PASSWORD
                    TEXT_EMAIL_ADDRESS, TEXT_WEB_EMAIL_ADDRESS -> Kind.USERNAME
                    else -> null
                }
            TYPE_CLASS_NUMBER -> if (variation == NUMBER_PASSWORD) Kind.PASSWORD else Kind.NONE
            TYPE_CLASS_PHONE, TYPE_CLASS_DATETIME -> Kind.NONE
            else -> null
        }
    }

    /** The field's names and hint, against the words for each kind. */
    private fun <Id> words(node: FormNode<Id>): Kind {
        val text = names(node)
        return when {
            text.isEmpty() -> Kind.TEXT
            EXCLUDED.any { it in text } -> Kind.NONE
            PASSWORD_WORDS.any { it in text } -> if (NEW_WORDS.any { it in text }) Kind.NEW_PASSWORD else Kind.PASSWORD
            USERNAME_WORDS.any { it in text } -> Kind.USERNAME
            else -> Kind.TEXT
        }
    }

    private fun <Id> isNew(node: FormNode<Id>, attributes: Map<String, String>): Boolean {
        val text = names(node) + " " + listOfNotNull(attributes["name"], attributes["id"]).joinToString(" ").lowercase()
        return NEW_WORDS.any { it in text }
    }

    private fun <Id> names(node: FormNode<Id>): String {
        val attributes = node.htmlAttributes.mapKeys { it.key.lowercase() }
        return listOfNotNull(node.idEntry, node.hint, attributes["name"], attributes["id"], attributes["placeholder"])
            .joinToString(" ")
            .lowercase()
    }

    private val PASSWORD_HINTS = setOf("password", "current-password", "currentpassword")
    private val NEW_PASSWORD_HINTS = setOf("newpassword", "new-password")
    private val USERNAME_HINTS = setOf("username", "emailaddress", "email", "newusername", "new-username")

    private val PASSWORD_WORDS = listOf("password", "passwd", "passwort", "pwd", "пароль", "parol")
    private val NEW_WORDS =
        listOf("new", "confirm", "repeat", "retype", "again", "verify", "нов", "повтор", "подтвер", "yangi", "takror", "tasdiq")
    private val USERNAME_WORDS =
        listOf(
            "username", "user", "login", "email", "e-mail", "mail", "account", "identifier",
            "логин", "пользовател", "почт", "foydalanuvchi", "pochta",
        )
    private val EXCLUDED =
        listOf("search", "captcha", "otp", "one-time", "2fa", "promo", "coupon", "поиск", "капч", "qidir")

    // android.text.InputType, here so the finder runs in JVM tests.
    private const val TYPE_MASK_CLASS = 0x0000000f
    private const val TYPE_MASK_VARIATION = 0x00000ff0
    private const val TYPE_CLASS_TEXT = 0x00000001
    private const val TYPE_CLASS_NUMBER = 0x00000002
    private const val TYPE_CLASS_PHONE = 0x00000003
    private const val TYPE_CLASS_DATETIME = 0x00000004
    private const val TEXT_EMAIL_ADDRESS = 0x00000020
    private const val TEXT_PASSWORD = 0x00000080
    private const val TEXT_VISIBLE_PASSWORD = 0x00000090
    private const val TEXT_WEB_EMAIL_ADDRESS = 0x000000d0
    private const val TEXT_WEB_PASSWORD = 0x000000e0
    private const val NUMBER_PASSWORD = 0x00000010
}
