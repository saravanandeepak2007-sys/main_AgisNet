package com.agisnet.navigation

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class LegacyDestinationCompatibilityTest {
    @Test
    fun legacyUrlAnalyzerRouteRedirectsToQrShield() {
        assertEquals(Destination.QR_SHIELD, legacyDestinationTarget(Destination.URL_ANALYZER))
        assertEquals("url-analyzer", Destination.URL_ANALYZER.route)
    }

    @Test
    fun legacyResultsRouteRedirectsToSharedMessageAnalysisState() {
        assertEquals(Destination.MESSAGE_ANALYZER, legacyDestinationTarget(Destination.RESULTS))
        assertEquals("results", Destination.RESULTS.route)
    }

    @Test
    fun currentRoutesDoNotRedirect() {
        assertNull(legacyDestinationTarget(Destination.HOME))
        assertNull(legacyDestinationTarget(Destination.SAVED_ANALYSIS))
    }
}
