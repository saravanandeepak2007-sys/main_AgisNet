package com.agisnet.data.share

import com.agisnet.ui.share.ShareUiState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ShareResultStateTest {
    @Test
    fun defaultStateIsSafeAndNotAnalyzing() {
        val state = ShareUiState()
        assertEquals("", state.text)
        assertFalse(state.isAnalyzing)
        assertFalse(state.canAnalyze)
        assertEquals(null, state.result)
        assertEquals(null, state.error)
    }

    @Test
    fun stateCanRepresentFailureWithoutVerdict() {
        val state = ShareUiState(text = "msg", canAnalyze = true, error = "NETWORK_FAILURE")
        assertEquals("msg", state.text)
        assertEquals("NETWORK_FAILURE", state.error)
        assertEquals(null, state.result)
    }
}
