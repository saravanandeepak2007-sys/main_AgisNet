package com.agisnet.data.offline

import com.agisnet.data.analysis.InputValidator
import com.agisnet.data.analysis.MessageCategory
import java.net.URI
import java.net.URLDecoder
import java.util.Locale

class LocalRulesEngine : OfflineAnalysisEngine {

    override fun analyze(text: String): OfflineAnalysisResult {
        val normalized = InputValidator.normalize(text)
        if (normalized.isBlank()) {
            return OfflineAnalysisResult(
                category = MessageCategory.UNCERTAIN,
                summary = "No message text was available for local review. Needs review.",
                indicators = listOf(
                    OfflineIndicator(
                        code = "empty_input",
                        title = "No text to review",
                        message = "The message was empty, so local rules could not review it.",
                    ),
                ),
            )
        }

        val lower = normalized.lowercase(Locale.ROOT)
        val urls = extractUrls(normalized)
        val indicators = mutableListOf<OfflineIndicator>()

        val hasCredentialRequest = containsAny(lower, CREDENTIAL_TERMS)
        val hasPaymentRequest = containsAny(lower, PAYMENT_TERMS)
        val hasUrgency = containsAny(lower, URGENCY_TERMS)
        val hasImpersonation = containsAny(lower, IMPERSONATION_TERMS)
        val hasPrizeLure = containsAny(lower, PRIZE_TERMS)
        val hasActionRequest = containsAny(lower, ACTION_TERMS)
        val suspiciousUrls = urls.filter { isSuspiciousUrl(it) }

        if (hasCredentialRequest) {
            indicators += OfflineIndicator(
                code = "credential_request",
                title = "Credential request detected",
                message = "The message asks for sensitive information such as a password, OTP, or PIN.",
            )
        }
        if (hasPaymentRequest) {
            indicators += OfflineIndicator(
                code = "payment_request",
                title = "Payment or money request detected",
                message = "The message asks for a payment, transfer, or other financial action.",
            )
        }
        if (hasImpersonation) {
            indicators += OfflineIndicator(
                code = "impersonation_or_threat",
                title = "Impersonation or pressure language detected",
                message = "The message uses account, authority, or threat language that can be used in scams.",
            )
        }
        if (suspiciousUrls.isNotEmpty()) {
            indicators += OfflineIndicator(
                code = "suspicious_link",
                title = "Suspicious link indicator detected",
                message = "A link in the message has patterns commonly used in suspicious links (for example IP/shortener/punycode/lookalike/obfuscated URL). Links were not opened or contacted.",
            )
        }
        if (hasPrizeLure) {
            indicators += OfflineIndicator(
                code = "prize_lure",
                title = "Prize or reward lure detected",
                message = "The message mentions a prize, reward, or unexpected win.",
            )
        }
        if (hasUrgency) {
            indicators += OfflineIndicator(
                code = "urgency_pressure",
                title = "Urgent pressure language detected",
                message = "The message pressures the reader to act quickly.",
            )
        }
        if (urls.isNotEmpty() && suspiciousUrls.isEmpty()) {
            indicators += OfflineIndicator(
                code = "link_present",
                title = "Link present",
                message = "The message contains a link. Links were not opened or contacted during local review.",
            )
        }
        if (urls.size > 1) {
            indicators += OfflineIndicator(
                code = "multiple_links",
                title = "Multiple links detected",
                message = "The message contains multiple links, which can be used to confuse or hide intent.",
            )
        }
        if (hasActionRequest && (hasCredentialRequest || hasPaymentRequest || hasImpersonation || hasPrizeLure || suspiciousUrls.isNotEmpty())) {
            indicators += OfflineIndicator(
                code = "action_request",
                title = "Action request detected",
                message = "The message asks the reader to take an action related to suspicious content.",
            )
        }

        val distinctIndicators = indicators.distinctBy { it.code }
        val strongCount = distinctIndicators.count { it.code in STRONG_CODES }
        val supportingCount = distinctIndicators.count { it.code in SUPPORTING_CODES }

        return when {
            strongCount >= 2 || (strongCount == 1 && supportingCount >= 1) -> OfflineAnalysisResult(
                category = MessageCategory.SUSPICIOUS,
                summary = "Suspicious indicators were found by local rules. Review carefully before taking action. This is not a guarantee of fraud.",
                indicators = distinctIndicators,
            )

            strongCount == 1 || supportingCount >= 2 -> OfflineAnalysisResult(
                category = MessageCategory.UNCERTAIN,
                summary = "Some indicators were found, but local rules cannot confirm the risk. Needs review. This is not a guarantee of safety.",
                indicators = distinctIndicators,
            )

            supportingCount == 1 -> OfflineAnalysisResult(
                category = MessageCategory.UNCERTAIN,
                summary = "A possible indicator was found, but evidence is limited. Needs review. This is not a guarantee of safety.",
                indicators = distinctIndicators,
            )

            normalized.length < 20 || normalized.split(Regex("\\s+")).size < 4 -> OfflineAnalysisResult(
                category = MessageCategory.UNCERTAIN,
                summary = "NO SUSPICIOUS INDICATORS FOUND by local rules, but the message is too short or lacks context for a confident local review. Needs review. This is not a guarantee of safety.",
                indicators = emptyList(),
            )

            else -> OfflineAnalysisResult(
                category = MessageCategory.NORMAL,
                summary = "NO SUSPICIOUS INDICATORS FOUND by local rules. This is not a guarantee of safety.",
                indicators = emptyList(),
            )
        }
    }

    private fun containsAny(text: String, terms: List<String>): Boolean = terms.any { text.contains(it) }

    internal fun extractUrls(text: String): List<String> {
        return URL_REGEX.findAll(text)
            .map { it.value.trimEnd('.', ',', ';', ':', ')', ']', '>', '"', '\'', '!') }
            .filter { it.startsWith("http://", true) || it.startsWith("https://", true) }
            .distinct()
            .toList()
    }

    internal fun isSuspiciousUrl(value: String): Boolean {
        val uri = runCatching { URI(value.trim()) }.getOrNull() ?: return true
        val scheme = uri.scheme?.lowercase(Locale.ROOT) ?: return true
        if (scheme != "http" && scheme != "https") return true
        val rawHost = uri.host ?: extractHostFallback(value) ?: return true
        val host = rawHost.lowercase(Locale.ROOT).trimEnd('.')
        if (host.isBlank()) return true
        if (host == "localhost") return true
        if (uri.userInfo != null) return true
        if (uri.port !in setOf(-1, 80, 443)) return true
        if (host.matches(Regex("""\d{1,3}(?:\.\d{1,3}){3}"""))) return true
        if (host.contains("xn--")) return true
        if (hasNonAscii(host)) return true
        if (host.count { it == '.' } >= 4) return true
        if (SHORTENER_HOSTS.any { host == it || host.endsWith(".") }) return true
        if (SUSPICIOUS_TLDS.any { host == it || host.endsWith(".") }) return true

        val decoded = runCatching { URLDecoder.decode(value, Charsets.UTF_8.name()) }.getOrNull()?.lowercase(Locale.ROOT) ?: value.lowercase(Locale.ROOT)
        val textLower = value.lowercase(Locale.ROOT)
        if (textLower.contains("@")) return true
        if (textLower.contains("%00") || textLower.contains("%2f%2f") || textLower.contains("%40")) return true
        if (containsAny(textLower, SUSPICIOUS_URL_TERMS) || containsAny(decoded, SUSPICIOUS_URL_TERMS)) return true
        if (scheme == "http" && containsAny(textLower, SENSITIVE_LINK_TERMS)) return true
        if (hasLookalikeBrandPattern(host)) return true
        if (containsAny(decoded, listOf("login=", "redirect=", "url=http", "next=http"))) return true
        return false
    }

    private fun extractHostFallback(value: String): String? {
        return runCatching {
            val noScheme = value.substringAfter("://", value)
            noScheme.substringBefore('/').substringBefore('?').substringBefore('#').substringBefore(':').ifBlank { null }
        }.getOrNull()
    }

    private fun hasNonAscii(value: String): Boolean = value.any { it.code > 127 }

    private fun hasLookalikeBrandPattern(host: String): Boolean {
        val labels = host.split('.')
        val sld = labels.dropLast(1).lastOrNull() ?: host
        val normalized = sld.replace("-", "").replace("0", "o").replace("1", "l").replace("3", "e")
        val brands = listOf("paypal", "google", "apple", "microsoft", "whatsapp", "facebook", "instagram", "amazon", "binance")
        return brands.any { brand -> normalized.contains(brand) && normalized != brand }
    }

    private companion object {
        val URL_REGEX = Regex("""(?i)\bhttps?://[^\s<>"']+""")

        val CREDENTIAL_TERMS = listOf(
            "otp", "one-time password", "one time password", "password", "passcode", "pin",
            "verification code", "security code", "login code", "confirm your code", "kyc", "verify otp",
        )
        val PAYMENT_TERMS = listOf(
            "bank transfer", "wire transfer", "send money", "payment", "pay now", "gift card",
            "refund fee", "processing fee", "credit card", "debit card", "upi", "crypto", "bitcoin", "paytm", "gpay",
        )
        val URGENCY_TERMS = listOf(
            "urgent", "immediately", "right now", "act now", "asap", "within minutes",
            "limited time", "final warning", "last chance", "expire today", "within 24 hours",
        )
        val IMPERSONATION_TERMS = listOf(
            "account suspended", "account locked", "account blocked", "verify your account",
            "security alert", "unusual activity", "bank support", "customer support",
            "tax authority", "police", "legal action", "suspended your account", "kyc update", "blocked today",
        )
        val PRIZE_TERMS = listOf(
            "you won", "winner", "prize", "reward", "lottery", "congratulations", "selected",
            "free gift", "claim now", "giveaway",
        )
        val ACTION_TERMS = listOf(
            "click", "tap", "open", "call", "reply", "send", "share", "confirm", "verify", "submit", "login",
        )
        val SUSPICIOUS_URL_TERMS = listOf(
            "login", "signin", "verify", "secure", "account", "update", "password", "wallet", "bank", "reset", "unlock",
        )
        val SENSITIVE_LINK_TERMS = listOf(
            "login", "signin", "verify", "account", "password", "payment", "bank", "upi", "wallet",
        )
        val SUSPICIOUS_TLDS = listOf("zip", "mov", "top", "xyz", "click", "gq", "tk", "ml", "cf")
        val SHORTENER_HOSTS = listOf("bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "rb.gy", "cutt.ly", "tiny.cc")

        val STRONG_CODES = setOf("credential_request", "payment_request", "impersonation_or_threat", "suspicious_link")
        val SUPPORTING_CODES = setOf("prize_lure", "urgency_pressure", "link_present", "action_request", "multiple_links")
    }
}
