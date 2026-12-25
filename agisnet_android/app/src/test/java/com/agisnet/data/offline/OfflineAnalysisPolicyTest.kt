package com.agisnet.data.offline

import com.agisnet.data.connectivity.ConnectivityState
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class OfflineAnalysisPolicyTest {
    @Test
    fun `uses local rules only for confirmed offline state`() {
        assertTrue(OfflineAnalysisPolicy.shouldUseOfflineLocalRules(ConnectivityState.OFFLINE))
        assertFalse(OfflineAnalysisPolicy.shouldUseOfflineLocalRules(ConnectivityState.ONLINE))
        assertFalse(OfflineAnalysisPolicy.shouldUseOfflineLocalRules(ConnectivityState.UNKNOWN))
    }
}
