package dev.sshkeymanager.android.autofill;

import android.app.Activity;
import android.content.Context;
import android.os.Bundle;
import android.text.InputType;
import android.view.View;
import android.view.ViewStructure;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;

import dev.sshkeymanager.android.test.R;

/**
 * Another app's sign-in screen, for the autofill tests: a user name and a
 * password field. With {@link #EXTRA_WEB_DOMAIN} the fields claim to be on
 * that web page, as any app can, though this app is no browser.
 *
 * <p>Java, framework classes only: it runs in the test APK's own process,
 * which has none of the app's libraries. The password field shows its text,
 * so the tests can read what was filled, and no field brings up the
 * keyboard: with a keyboard that takes inline suggestions, they would show in
 * its strip, which UiAutomator can't read, instead of the dropdown.
 */
public class LoginFormActivity extends Activity {
    public static final String EXTRA_WEB_DOMAIN = "web_domain";

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        String domain = getIntent().getStringExtra(EXTRA_WEB_DOMAIN);
        LinearLayout form = domain == null ? new LinearLayout(this) : new WebForm(this, domain);
        form.setOrientation(LinearLayout.VERTICAL);
        int padding = (int) (24 * getResources().getDisplayMetrics().density);
        form.setPadding(padding, padding, padding, padding);

        EditText username = new EditText(this);
        username.setId(R.id.login_username);
        username.setHint("User name");
        username.setAutofillHints(View.AUTOFILL_HINT_USERNAME);
        username.setInputType(InputType.TYPE_CLASS_TEXT);
        username.setShowSoftInputOnFocus(false);
        form.addView(username);

        EditText password = new EditText(this);
        password.setId(R.id.login_password);
        password.setHint("Password");
        password.setAutofillHints(View.AUTOFILL_HINT_PASSWORD);
        password.setInputType(InputType.TYPE_CLASS_TEXT);
        password.setShowSoftInputOnFocus(false);
        form.addView(password);

        // Clear of the status bar: the fields must be where a tap lands.
        FrameLayout root = new FrameLayout(this);
        root.setFitsSystemWindows(true);
        root.addView(form);
        setContentView(root);
    }

    /** A form that says it is the page at {@code domain}. */
    private static final class WebForm extends LinearLayout {
        private final String domain;

        WebForm(Context context, String domain) {
            super(context);
            this.domain = domain;
        }

        @Override
        public void onProvideAutofillStructure(ViewStructure structure, int flags) {
            super.onProvideAutofillStructure(structure, flags);
            structure.setWebDomain("https://" + domain);
        }
    }
}
