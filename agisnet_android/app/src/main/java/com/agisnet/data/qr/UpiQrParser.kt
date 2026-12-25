package com.agisnet.data.qr

import java.net.URI
import java.net.URLDecoder

object UpiQrParser {
    private val duplicateParameterNames = setOf("pa", "pn", "am", "cu", "tn", "tr", "mc")

    fun parse(rawValue: String): QrPayload {
        val value = rawValue.trim()
        val uri = runCatching { URI(value) }.getOrNull()
            ?: return QrPayload.Invalid("The QR payload is not a valid URI.")
        if (!uri.scheme.equals("upi", ignoreCase = true)) {
            return QrPayload.Invalid("The QR payload is not a UPI payment URI.")
        }
        val rawQuery = uri.rawQuery?.takeIf { it.isNotBlank() }
            ?: return QrPayload.Invalid("The UPI URI has no payment parameters.")

        val parameters = mutableMapOf<String, MutableList<String>>()
        for (part in rawQuery.split('&')) {
            val equals = part.indexOf('=')
            if (equals <= 0) {
                return QrPayload.Invalid("The UPI URI contains a malformed parameter.")
            }
            val rawName = part.substring(0, equals)
            val rawData = part.substring(equals + 1)
            if (rawName.isBlank() || rawData.isBlank()) {
                return QrPayload.Invalid("The UPI URI contains an empty parameter.")
            }
            val name = rawName.lowercase()
            if (name !in allowedParameters) {
                return QrPayload.Invalid("The UPI URI contains an unsupported parameter.")
            }
            val decoded = runCatching {
                URLDecoder.decode(rawData, Charsets.UTF_8.name())
            }.getOrNull() ?: return QrPayload.Invalid("The UPI URI contains invalid text encoding.")
            if (decoded.contains('\u0000')) {
                return QrPayload.Invalid("The UPI URI contains invalid text.")
            }
            parameters.getOrPut(name) { mutableListOf() }.add(decoded)
        }

        if (parameters.values.any { it.size > 1 && it.first().isNotBlank() }) {
            return QrPayload.Invalid("The UPI URI contains duplicated payment parameters.")
        }

        val payeeVpa = parameters["pa"]?.firstOrNull()?.trim()
            ?: return QrPayload.Invalid("The UPI payment destination is missing.")
        if (!isValidVpa(payeeVpa)) {
            return QrPayload.Invalid("The UPI payment destination is malformed.")
        }
        val amount = parameters["am"]?.firstOrNull()?.trim()
        if (amount != null && !Regex("""^(?:0|[1-9]\d*)(?:\.\d{1,2})?$""").matches(amount)) {
            return QrPayload.Invalid("The UPI amount format is invalid.")
        }
        val currency = parameters["cu"]?.firstOrNull()?.trim()
        if (currency != null && currency.uppercase() != "INR") {
            return QrPayload.Invalid("The UPI currency is unsupported.")
        }

        return QrPayload.Upi(
            UpiPaymentPayload(
                payeeVpa = payeeVpa,
                payeeName = parameters["pn"]?.firstOrNull()?.trim(),
                amount = amount,
                currency = currency ?: "INR",
                transactionNote = parameters["tn"]?.firstOrNull()?.trim(),
                transactionReference = parameters["tr"]?.firstOrNull()?.trim(),
            ),
        )
    }

    fun isValidVpa(value: String): Boolean =
        Regex("""^[A-Za-z0-9._-]{2,64}@[A-Za-z][A-Za-z0-9.-]{1,64}$""").matches(value)

    private val allowedParameters = duplicateParameterNames + setOf("url")
}
