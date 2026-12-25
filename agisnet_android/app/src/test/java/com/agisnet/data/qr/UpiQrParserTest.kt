package com.agisnet.data.qr

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class UpiQrParserTest {
    @Test
    fun parsesGenuineShapeUpiPayload() {
        val payload = UpiQrParser.parse("upi://pay?pa=merchant@upi&pn=Example%20Merchant&am=125.50&cu=INR&tn=Synthetic")

        assertTrue(payload is QrPayload.Upi)
        val payment = (payload as QrPayload.Upi).payment
        assertEquals("merchant@upi", payment.payeeVpa)
        assertEquals("Example Merchant", payment.payeeName)
        assertEquals("125.50", payment.amount)
        assertEquals("INR", payment.currency)
    }

    @Test
    fun rejectsMalformedOrDuplicatedUpiParameters() {
        assertTrue(
            UpiQrParser.parse("upi://pay?pa=merchant@upi&pa=other@upi") is QrPayload.Invalid,
        )
        assertTrue(
            UpiQrParser.parse("upi://pay?pa=not-a-vpa&am=10") is QrPayload.Invalid,
        )
        assertTrue(
            UpiQrParser.parse("upi://pay?pa=merchant@upi&am=-10") is QrPayload.Invalid,
        )
        assertTrue(
            UpiQrParser.parse("upi://pay?pa=merchant@upi&cu=USD") is QrPayload.Invalid,
        )
    }

    @Test
    fun unknownVpaIsNotVerifiedAsMerchant() {
        val result = QrShieldEngine.classify("upi://pay?pa=unknown@upi&pn=Unknown")

        assertEquals(QrPayloadKind.UPI_PAYMENT, result.payloadKind)
        assertEquals(QrSecurityCategory.UNKNOWN, result.category)
        assertTrue(result.evidence.any { it.code == "merchant_unverified" })
    }
}
