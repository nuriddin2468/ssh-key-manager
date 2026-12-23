package dev.sshkeymanager.android

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import java.util.concurrent.CopyOnWriteArrayList
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.job
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.TestDispatcher
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withTimeout
import org.junit.rules.TestWatcher
import org.junit.runner.Description

/**
 * Runs view models' `viewModelScope` (the main dispatcher) on a test
 * dispatcher. A model that works on real threads (`Dispatchers.IO`) goes
 * through [ending]: what it still does when its test is over would come back
 * to a main dispatcher that is gone, and fail the test after it.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class MainDispatcherRule(val dispatcher: TestDispatcher = UnconfinedTestDispatcher()) : TestWatcher() {
    private val models = CopyOnWriteArrayList<ViewModel>()

    /** `model`, whose work ends with the test. */
    fun <T : ViewModel> ending(model: T): T = model.also { models += it }

    override fun starting(description: Description) = Dispatchers.setMain(dispatcher)

    override fun finished(description: Description) {
        try {
            // Cancelled is not enough: a block on a real thread runs to its end, and then comes back here.
            runBlocking { withTimeout(10_000) { models.forEach { it.viewModelScope.coroutineContext.job.cancelAndJoin() } } }
        } finally {
            Dispatchers.resetMain()
        }
    }
}
