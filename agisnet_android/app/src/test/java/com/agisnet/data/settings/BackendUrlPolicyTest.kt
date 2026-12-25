package com.agisnet.data.settings

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BackendUrlPolicyTest {
    @Test
    fun acceptsHttpsBackendUrls() {
        assertTrue(BackendUrlPolicy.isValid("https://api.example.test", allowEmulatorHttp = false))
        assertTrue(BackendUrlPolicy.isValid("https://api.example.test:8443/", allowEmulatorHttp = false))
    }

    @Test
    fun permitsOnlyTheAndroidEmulatorHostOverHttpInDebugMode() {
        assertTrue(
            BackendUrlPolicy.isValid("http://10.0.2.2:8000", allowEmulatorHttp = true),
        )
        assertFalse(
            BackendUrlPolicy.isValid("http://10.0.2.2:8000", allowEmulatorHttp = false),
        )
        assertFalse(
            BackendUrlPolicy.isValid("http://example.test", allowEmulatorHttp = true),
        )
        assertTrue(
            BackendUrlPolicy.isValid("http://10.158.222.236:8000", allowEmulatorHttp = true),
        )
        assertFalse(
            BackendUrlPolicy.isValid("http://10.158.222.236:8000", allowEmulatorHttp = false),
        )
    }

    @Test
    fun rejectsCredentialsPathsQueriesAndFragments() {
        assertFalse(BackendUrlPolicy.isValid("https://user:pass@example.test", true))
        assertFalse(BackendUrlPolicy.isValid("https://example.test/api", true))
        assertFalse(BackendUrlPolicy.isValid("https://example.test?token=x", true))
        assertFalse(BackendUrlPolicy.isValid("https://example.test/#fragment", true))
    }

    @Test
    fun releaseFallsBackToConfiguredHttpsWhenAnOldLanUrlWasSaved() {
        assertEquals(
            "https://api.example.test",
            BackendUrlPolicy.resolveBaseUrl(
                savedUrl = "http://192.168.1.20:8000",
                defaultUrl = "https://api.example.test",
                allowEmulatorHttp = false,
            ),
        )
    }

    @Test
    fun debugKeepsAValidSavedLanUrl() {
        assertEquals(
            "http://192.168.1.20:8000",
            BackendUrlPolicy.resolveBaseUrl(
                savedUrl = " http://192.168.1.20:8000/ ",
                defaultUrl = "http://10.0.2.2:8000",
                allowEmulatorHttp = true,
            ),
        )
    }
}
