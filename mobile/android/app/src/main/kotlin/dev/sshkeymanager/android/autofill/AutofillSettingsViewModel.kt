package dev.sshkeymanager.android.autofill

import android.content.Context
import android.view.autofill.AutofillManager
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import dev.sshkeymanager.android.R
import dev.sshkeymanager.android.ui.Notice
import dev.sshkeymanager.android.core.ErrorCode
import dev.sshkeymanager.android.ui.coreCode
import dev.sshkeymanager.android.ui.messageFor
import dev.sshkeymanager.android.vault.VaultSession
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/** Whether this app is the phone's autofill service; tests stand in for Android's. */
interface AutofillStatus {
    /** The phone lets apps fill other apps. */
    val supported: Boolean

    /** This app is the autofill service now. */
    fun isOn(): Boolean

    /** Stops being the autofill service. */
    fun turnOff()
}

class SystemAutofillStatus(context: Context) : AutofillStatus {
    private val manager = context.getSystemService(AutofillManager::class.java)

    override val supported: Boolean get() = manager?.isAutofillSupported == true

    override fun isOn() = manager?.hasEnabledAutofillServices() == true

    override fun turnOff() {
        manager?.disableAutofillServices()
    }
}

/** An app the user let have logins, as Settings lists it. */
data class AllowedAppRow(val packageName: String, val label: String?, val logins: List<String>)

data class AutofillSettingsState(
    val supported: Boolean,
    val on: Boolean,
    /** `null` until read, or while [appsUnreadable]. */
    val apps: List<AllowedAppRow>? = null,
    /** The list of allowed apps can't be read (damaged, or a newer version's): no app is filled until it is reset. */
    val appsUnreadable: Boolean = false,
)

class AutofillSettingsViewModel(
    private val session: VaultSession,
    private val autofill: AutofillBridge,
    private val status: AutofillStatus,
    private val labelOf: (String) -> String?,
) : ViewModel() {
    private val state = MutableStateFlow(AutofillSettingsState(status.supported, status.isOn()))
    val uiState: StateFlow<AutofillSettingsState> = state.asStateFlow()

    private val notices = Channel<Notice>(Channel.BUFFERED)
    val notice = notices.receiveAsFlow()

    /** Reads again whether the service is on, e.g. back from the system's settings, and the allowed apps. */
    fun refresh() {
        state.update { it.copy(on = status.isOn()) }
        viewModelScope.launch {
            val apps =
                try {
                    session.read { autofill.apps() }
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (failure: Exception) {
                    if (failure.coreCode == ErrorCode.PARSE) {
                        state.update { it.copy(apps = null, appsUnreadable = true) }
                    } else {
                        notices.send(Notice.Text(messageFor(failure)))
                    }
                    return@launch
                }
            state.update { current ->
                current.copy(
                    apps = apps.map { AllowedAppRow(it.packageName, labelOf(it.packageName), it.logins) },
                    appsUnreadable = false,
                )
            }
        }
    }

    fun turnOff() {
        status.turnOff()
        state.update { it.copy(on = status.isOn()) }
    }

    /** Starts the list of allowed apps over: every app is asked again at its next fill. */
    fun resetApps() {
        viewModelScope.launch {
            try {
                session.read { autofill.resetApps() }
                notices.send(Notice.Text(R.string.autofill_apps_reset_done))
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (failure: Exception) {
                notices.send(Notice.Text(messageFor(failure)))
            }
            refresh()
        }
    }

    /** Forgets an app: its next fill asks again, and records how it is signed then. */
    fun forget(app: AllowedAppRow) {
        viewModelScope.launch {
            try {
                session.read { autofill.forgetApp(app.packageName) }
                notices.send(Notice.Text(R.string.autofill_forgotten, app.label ?: app.packageName))
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (failure: Exception) {
                notices.send(Notice.Text(messageFor(failure)))
            }
            refresh()
        }
    }
}
