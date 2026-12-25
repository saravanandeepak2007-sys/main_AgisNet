package com.agisnet.data.sms

import android.telephony.SmsMessage

object SmsBroadcastParser {
    fun parse(pdus: Array<*>, format: String?): ParsedSms? {
        if (pdus.isEmpty() || format.isNullOrBlank()) return null
        return try {
            val segments = pdus.map { value ->
                val pdu = value as? ByteArray ?: return null
                val message = SmsMessage.createFromPdu(pdu, format) ?: return null
                SmsSegment(
                    sender = message.originatingAddress,
                    body = message.messageBody,
                    timestampMillis = message.timestampMillis,
                )
            }
            SmsMessageParser.combine(segments)
        } catch (_: IllegalArgumentException) {
            null
        }
    }
}
