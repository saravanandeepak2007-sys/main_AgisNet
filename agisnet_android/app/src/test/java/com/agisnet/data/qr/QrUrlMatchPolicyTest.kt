package com.agisnet.data.qr

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import com.agisnet.data.qr.intel.QrUrlMatchPolicy

class QrUrlMatchPolicyTest {
    @Test
    fun idnaDotSegmentsDefaultPortAndFragmentNormalizeDeterministically() {
        val candidates = QrUrlMatchPolicy.candidates("HTTPS://BÜCHER.example:443/a/../shop#details")

        assertTrue(candidates.isNotEmpty())
        assertEquals("url:https://xn--bcher-kva.example/shop", candidates.first().indicator)
        assertEquals(QrThreatMatchType.EXACT_URL, candidates.first().matchType)
    }

    @Test
    fun queryIsPartOfExactUrlButDomainLookupUsesOnlyHost() {
        val candidates = QrUrlMatchPolicy.candidates("https://shop.example/path?item=synthetic")

        assertEquals("url:https://shop.example/path?item=synthetic", candidates[0].indicator)
        assertTrue(candidates.any { it.indicator == "domain:shop.example" && it.matchType == QrThreatMatchType.DOMAIN })
    }

    @Test
    fun unsupportedSchemesAndMalformedAuthoritiesProduceNoCandidates() {
        assertTrue(QrUrlMatchPolicy.candidates("javascript:alert(1)").isEmpty())
        assertTrue(QrUrlMatchPolicy.candidates("https:///missing-host").isEmpty())
    }
}
