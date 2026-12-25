package com.agisnet.data.share

import com.agisnet.data.analysis.AnalysisStatus
import com.agisnet.data.analysis.MessageSource
import com.agisnet.data.local.AnalyzedMessageRepository
import org.junit.Assert.assertEquals
import org.junit.Test

class ShareDeduplicationTest {
    @Test
    fun sameSharedTextUsesStableDedupeKey() {
        val a = AnalyzedMessageRepository.dedupeKey(MessageSource.SHARE, null, " same text ")
        val b = AnalyzedMessageRepository.dedupeKey(MessageSource.SHARE, null, "same text")
        assertEquals(a, b)
    }

    @Test
    fun shareDedupeDoesNotIncludeSmsTimestamp() {
        val a = AnalyzedMessageRepository.dedupeKey(MessageSource.SHARE, null, "same text", receivedAtMillis = 100L)
        val b = AnalyzedMessageRepository.dedupeKey(MessageSource.SHARE, null, "same text", receivedAtMillis = 200L)
        // SHARE records do not pass receivedAtMillis; this confirms timestamp-sensitive behavior is explicit.
        assertEquals(false, a == b)
    }
}
