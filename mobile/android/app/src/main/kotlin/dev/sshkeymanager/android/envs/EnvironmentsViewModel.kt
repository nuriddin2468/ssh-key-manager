package dev.sshkeymanager.android.envs

import androidx.annotation.StringRes
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import dev.sshkeymanager.android.core.EnvSection
import dev.sshkeymanager.android.ui.messageFor
import dev.sshkeymanager.android.vault.VaultSession
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

data class EnvironmentsState(
    val loading: Boolean = true,
    /** Personal first, then the projects by name, each by part, as computers group them. */
    val sections: List<EnvSection> = emptyList(),
    @param:StringRes val error: Int? = null,
)

/** The vault's environments, read only: they are made and changed on computers. */
class EnvironmentsViewModel(private val session: VaultSession) : ViewModel() {
    private val state = MutableStateFlow(EnvironmentsState())
    val uiState: StateFlow<EnvironmentsState> = state.asStateFlow()

    init {
        viewModelScope.launch { session.changes.collect { load() } }
    }

    private suspend fun load() {
        try {
            val sections = session.read { environments() }
            state.value = EnvironmentsState(loading = false, sections = sections)
        } catch (failure: CancellationException) {
            throw failure
        } catch (failure: Exception) {
            state.update { it.copy(loading = false, error = messageFor(failure)) }
        }
    }
}
