package dev.sshkeymanager.android.autofill

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class FormFinderTest {
    private fun field(
        id: String,
        hints: List<String> = emptyList(),
        inputType: Int = TEXT,
        idEntry: String? = null,
        hint: String? = null,
        html: Map<String, String>? = null,
        focused: Boolean = false,
        importance: Importance = Importance.AUTO,
        visible: Boolean = true,
    ) = FormNode(
        id = id,
        hints = hints,
        htmlTag = html?.let { "input" },
        htmlAttributes = html.orEmpty(),
        inputType = inputType,
        idEntry = idEntry,
        hint = hint,
        isText = true,
        focused = focused,
        importance = importance,
        visible = visible,
    )

    private fun screen(vararg children: FormNode<String>) = listOf(FormNode(children = children.toList()))

    private fun page(domain: String, scheme: String? = "https", vararg children: FormNode<String>) =
        FormNode(webDomain = domain, webScheme = scheme, children = children.toList())

    @Test
    fun `autofill hints come first`() {
        val form =
            FormFinder.find(
                screen(
                    field("search", idEntry = "search_box"),
                    field("user", hints = listOf("username")),
                    // Named "password" but hinted as a code: the hint wins.
                    field("code", hints = listOf("smsOTPCode"), idEntry = "password_code"),
                    field("pass", hints = listOf("password")),
                ),
            )!!
        assertEquals("user", form.username)
        assertEquals("pass", form.password)
        assertNull(form.webDomain)
    }

    @Test
    fun `the keyboard a field asks for says what it is`() {
        val form = FormFinder.find(screen(field("mail", inputType = TEXT or EMAIL), field("pin", inputType = NUMBER or NUMBER_PASSWORD)))!!
        assertEquals("mail", form.username)
        assertEquals("pin", form.password)
    }

    @Test
    fun `names and hints in English, Russian and Uzbek`() {
        for ((user, pass) in listOf("login_field" to "user_password", "Логин" to "Пароль", "Foydalanuvchi nomi" to "Parol")) {
            val form = FormFinder.find(screen(field("u", hint = user), field("p", hint = pass, inputType = TEXT)))!!
            assertEquals(user, "u", form.username)
            assertEquals(pass, "p", form.password)
        }
    }

    @Test
    fun `the text field before the password is the user name when nothing names it`() {
        val form = FormFinder.find(screen(field("a"), field("b"), field("pass", inputType = TEXT or PASSWORD), field("after")))!!
        assertEquals("b", form.username)
        assertEquals("pass", form.password)
    }

    @Test
    fun `new passwords, codes and searches are never filled`() {
        assertNull(FormFinder.find(screen(field("new", hints = listOf("newPassword")), field("search", hint = "Search"))))
        assertNull(FormFinder.find(screen(field("a", inputType = TEXT or PASSWORD, idEntry = "confirm_password"))))
        assertNull(FormFinder.find(screen(field("otp", hint = "One-time code"), field("card", hints = listOf("creditCardNumber")))))
        val change =
            FormFinder.find(
                screen(
                    field("current", inputType = TEXT or PASSWORD, idEntry = "current_password"),
                    field("new", inputType = TEXT or PASSWORD, idEntry = "new_password"),
                ),
            )!!
        assertEquals("current", change.password)
    }

    @Test
    fun `a user name alone is a step of its own`() {
        val form = FormFinder.find(screen(field("email", hints = listOf("emailAddress"), focused = true)))!!
        assertEquals("email", form.username)
        assertNull(form.password)
        // A field nothing names is no user name without a password after it.
        assertNull(FormFinder.find(screen(field("anything"))))
    }

    @Test
    fun `web pages say what their fields are`() {
        val form =
            FormFinder.find(
                listOf(
                    page(
                        "github.com",
                        "https",
                        field("q", html = mapOf("type" to "search", "name" to "q")),
                        field("login", html = mapOf("type" to "text", "autocomplete" to "username")),
                        field("password", html = mapOf("type" to "password", "autocomplete" to "current-password")),
                        field("new", html = mapOf("type" to "password", "autocomplete" to "new-password")),
                    ),
                ),
            )!!
        assertEquals("login", form.username)
        assertEquals("password", form.password)
        assertEquals("github.com", form.webDomain)
        assertEquals("https", form.webScheme)
    }

    @Test
    fun `fields of another page's frame stay apart`() {
        // A page on bank.com with a frame of evil.example holding the password field.
        val form =
            FormFinder.find(
                listOf(
                    page(
                        "bank.com",
                        "https",
                        field("user", html = mapOf("type" to "email")),
                        page("evil.example", null, field("pass", html = mapOf("type" to "password"))),
                    ),
                ),
            )!!
        assertEquals("pass", form.password)
        assertEquals("evil.example", form.webDomain)
        assertNull(form.webScheme)
        assertNull(form.username)
    }

    @Test
    fun `focused fields win, hidden and excluded ones never count`() {
        val form =
            FormFinder.find(
                screen(
                    field("p1", hints = listOf("password")),
                    field("p2", hints = listOf("password"), focused = true),
                    field("hidden", hints = listOf("username"), visible = false),
                    FormNode(importance = Importance.NO_EXCLUDE_DESCENDANTS, children = listOf(field("excluded", hints = listOf("username")))),
                    field("no", hints = listOf("username"), importance = Importance.NO),
                ),
            )!!
        assertEquals("p2", form.password)
        assertNull(form.username)
    }

    private companion object {
        const val TEXT = 0x1
        const val NUMBER = 0x2
        const val EMAIL = 0x20
        const val PASSWORD = 0x80
        const val NUMBER_PASSWORD = 0x10
    }
}
