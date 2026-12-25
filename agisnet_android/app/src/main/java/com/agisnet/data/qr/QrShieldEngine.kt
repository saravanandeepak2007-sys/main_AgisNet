package com.agisnet.data.qr

import java.net.URI
import java.util.Locale

/** Classifies decoded QR text on-device. It never opens URLs or executes payload actions. */
object QrShieldEngine {
    private val webUrl = Regex("(?i)https?://[^\\s<>\\\"']+")

    fun classify(rawValue: String, threatMatch: QrThreatMatch? = null): QrShieldResult {
        val raw = rawValue.trim()
        if (raw.isBlank()) {
            return QrRiskScorer.classify(
                "", QrPayloadKind.INVALID,
                listOf(QrEvidence("empty_payload", "Empty payload", "The QR code contained no readable content.")),
            )
        }

        val upi = runCatching { UpiQrParser.parse(raw) }.getOrElse { QrPayload.Invalid("The UPI payload could not be parsed.") }
        if (upi is QrPayload.Upi) {
            return QrRiskScorer.classify(
                raw,
                QrPayloadKind.UPI_PAYMENT,
                listOf(
                    QrEvidence("merchant_unverified", "Merchant unverified", "The recipient value is QR content, not proof of merchant identity."),
                    QrEvidence("recipient_unverified", "Recipient not authenticated", "No trusted recipient registry is available offline."),
                    QrEvidence("external_payment_app", "External payment action", "AgisNet does not open or submit payment automatically."),
                ),
                upiPayload = upi.payment,
            )
        }
        if (raw.startsWith("upi:", ignoreCase = true)) {
            return QrRiskScorer.classify(
                raw,
                QrPayloadKind.INVALID,
                listOf(QrEvidence("invalid_upi", "Malformed UPI QR", (upi as? QrPayload.Invalid)?.reason ?: "UPI payload could not be validated.", weight = 55)),
            )
        }

        val uri = runCatching { URI(raw) }.getOrNull()
        val scheme = uri?.scheme?.lowercase(Locale.ROOT)
        if (scheme == "http" || scheme == "https") return WebsiteQrAnalyzer.analyze(raw, threatMatch)

        val embeddedUrls = webUrl.findAll(raw).map { it.value.trimEnd('.', ',', ')', ']', '!', '?') }.distinct().toList()
        if (embeddedUrls.isNotEmpty()) {
            val evidence = embeddedUrls.flatMap { WebsiteQrAnalyzer.analyze(it).evidence }
                .distinctBy { it.code }
                .toMutableList()
            evidence += QrEvidence("embedded_web_destination", "Embedded website destination", "A website URL is embedded in this QR text and was not contacted.", weight = 5)
            return QrRiskScorer.classify(raw, QrPayloadKind.TEXT, evidence, threatMatch = threatMatch)
        }

        val kind = when {
            raw.startsWith("WIFI:", ignoreCase = true) -> QrPayloadKind.WIFI
            scheme == "tel" -> QrPayloadKind.PHONE
            scheme in setOf("sms", "smsto", "mms", "mmsto") -> QrPayloadKind.SMS
            scheme in setOf("mailto", "matmsg") -> QrPayloadKind.EMAIL
            scheme in setOf("intent", "market", "android-app") -> QrPayloadKind.APP_LINK
            scheme == "geo" -> QrPayloadKind.OTHER
            scheme != null -> QrPayloadKind.OTHER
            else -> QrPayloadKind.TEXT
        }
        val evidence = when (kind) {
            QrPayloadKind.WIFI -> listOf(QrEvidence("wifi_configuration", "Wi-Fi configuration", "This QR may contain network credentials. AgisNet will not connect automatically."))
            QrPayloadKind.PHONE, QrPayloadKind.SMS, QrPayloadKind.EMAIL, QrPayloadKind.APP_LINK ->
                listOf(QrEvidence("unsupported_action", "Action payload", "This QR may initiate an external action. AgisNet will not execute it automatically."))
            else -> listOf(QrEvidence("unsupported_payload", "Unrecognized content", "No trusted reputation source or supported interpretation is available offline."))
        }
        return QrRiskScorer.classify(raw, kind, evidence, threatMatch = threatMatch)
    }
}
