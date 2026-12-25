package com.agisnet.ui.analysis

import com.agisnet.data.connectivity.ConnectivityState
import com.agisnet.data.offline.OfflineAnalysisPolicy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AnalysisViewModelRoutingTest {

    @Test
    fun `unknown connectivity routes to cloud path and never offline rules`() {
        val route = resolveManualAnalysisRoute(ConnectivityState.UNKNOWN)

        assertEquals(ManualAnalysisRoute.CLOUD, route)
        assertFalse(OfflineAnalysisPolicy.shouldUseOfflineLocalRules(ConnectivityState.UNKNOWN))
    }

    @Test
    fun `confirmed offline routes to local rules`() {
        val route = resolveManualAnalysisRoute(ConnectivityState.OFFLINE)

        assertEquals(ManualAnalysisRoute.OFFLINE_LOCAL_RULES, route)
    }

    @Test
    fun `confirmed online routes to cloud path`() {
        val route = resolveManualAnalysisRoute(ConnectivityState.ONLINE)

        assertEquals(ManualAnalysisRoute.CLOUD, route)
    }

    @Test
    fun `unknown connectivity keeps analyze available for explicit cloud attempt when configured`() {
        val state = AnalysisUiState(
            message = "Suspicious test message",
            tokenConfigured = true,
            backendUrl = "https://example.com",
            isOnline = false,
            connectivityKnown = false,
            offlineMode = false,
        )

        assertTrue(state.canAnalyze)
        assertFalse(state.offlineMode)
    }

    @Test
    fun `unknown connectivity does not enable offline mode or automatic submission`() {
        val state = AnalysisUiState(
            message = "Suspicious test message",
            tokenConfigured = true,
            backendUrl = "https://example.com",
            isOnline = false,
            connectivityKnown = false,
            offlineMode = false,
        )

        // Route selection is cloud-only when unknown; analyze() is still user-triggered only.
        assertEquals(
            ManualAnalysisRoute.CLOUD,
            resolveManualAnalysisRoute(ConnectivityState.UNKNOWN),
        )
        assertFalse(state.isAnalyzing)
        assertEquals(null, state.result)
        assertEquals(null, state.error)
    }

    @Test
    fun `confirmed offline allows explicit local analysis without cloud config`() {
        val state = AnalysisUiState(
            message = "Suspicious test message",
            tokenConfigured = false,
            backendUrl = "",
            isOnline = false,
            connectivityKnown = true,
            offlineMode = true,
        )

        assertTrue(state.canAnalyze)
    }

    @Test
    fun `confirmed online still requires cloud configuration`() {
        val missingConfig = AnalysisUiState(
            message = "Suspicious test message",
            tokenConfigured = false,
            backendUrl = "",
            isOnline = true,
            connectivityKnown = true,
            offlineMode = false,
        )
        val configured = missingConfig.copy(tokenConfigured = true, backendUrl = "https://example.com")

        assertFalse(missingConfig.canAnalyze)
        assertTrue(configured.canAnalyze)
    }
}
