package com.agisnet.data.sms

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class SmsMessageParserTest {
    @Test
    fun parsesSinglePartSms() {
        val parsed = SmsMessageParser.combine(
            listOf(SmsSegment(sender = "+15550000001", body = "synthetic message", timestampMillis = 100L)),
        )

        assertEquals("+15550000001", parsed?.sender)
        assertEquals("synthetic message", parsed?.body)
        assertEquals(100L, parsed?.receivedAtMillis)
    }

    @Test
    fun combinesMultipartBodiesAndKeepsSenderLocal() {
        val parsed = SmsMessageParser.combine(
            listOf(
                SmsSegment(sender = "+15550000001", body = "synthetic ", timestampMillis = 100L),
                SmsSegment(sender = "+15550000001", body = "message", timestampMillis = 200L),
            ),
        )

        assertEquals("+15550000001", parsed?.sender)
        assertEquals("synthetic message", parsed?.body)
        assertEquals(200L, parsed?.receivedAtMillis)
    }

    @Test
    fun rejectsSegmentsFromDifferentSenders() {
        val parsed = SmsMessageParser.combine(
            listOf(
                SmsSegment(sender = "sender-a", body = "part one", timestampMillis = 100L),
                SmsSegment(sender = "sender-b", body = "part two", timestampMillis = 200L),
            ),
        )

        assertNull(parsed)
    }

    @Test
    fun rejectsEmptyOrIncompleteMultipartMessages() {
        assertNull(SmsMessageParser.combine(emptyList()))
        assertNull(
            SmsMessageParser.combine(
                listOf(SmsSegment(sender = "sender", body = "", timestampMillis = 100L)),
            ),
        )
        assertNull(
            SmsMessageParser.combine(
                listOf(
                    SmsSegment(sender = "sender", body = "part one", timestampMillis = 100L),
                    SmsSegment(sender = "sender", body = null, timestampMillis = 200L),
                ),
            ),
        )
    }
}
