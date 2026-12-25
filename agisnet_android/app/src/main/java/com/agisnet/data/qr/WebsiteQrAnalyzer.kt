package com.agisnet.data.qr

import java.net.IDN
import java.net.URI
import java.net.URLDecoder
import java.util.Locale

object WebsiteQrAnalyzer {
    fun analyze(
        rawUrl: String,
        threatMatch: QrThreatMatch? = null,
        threatDatabaseUpdatedAtMillis: Long? = null,
    ): QrShieldResult {
        val trimmed = rawUrl.trim()
        val uri = runCatching { URI(trimmed) }.getOrNull()
            ?: return QrRiskScorer.classify(
                trimmed,
                QrPayloadKind.INVALID,
                listOf(QrEvidence("invalid_url", "Invalid URL", "The QR payload is not a valid URI.", weight = 50)),
            )
        val scheme = uri.scheme?.lowercase(Locale.ROOT)
        val hostValue = extractHost(uri)
        if (scheme !in setOf("http", "https") || hostValue.isNullOrBlank()) {
            return QrRiskScorer.classify(
                trimmed,
                QrPayloadKind.INVALID,
                listOf(QrEvidence("invalid_url", "Invalid website URL", "A website QR must have an HTTP or HTTPS scheme and a host.", weight = 35)),
            )
        }

        val evidence = mutableListOf<QrEvidence>()
        val unicodeHost = hostValue.any { it.code > 127 }
        val asciiHost = runCatching { IDN.toASCII(hostValue, IDN.USE_STD3_ASCII_RULES).lowercase(Locale.ROOT) }
            .getOrNull()
        val host = (asciiHost ?: hostValue.lowercase(Locale.ROOT)).trimEnd('.')
        val isIpv6 = hostValue.startsWith("[") || hostValue.contains(':')
        val isIpv4 = IPV4.matches(host)

        if (uri.rawUserInfo != null) {
            evidence += evidence("url_userinfo", "Misleading URL user information", "The URL contains user information before the host, which can disguise its actual destination.", 25)
        }
        if (scheme == "http") {
            evidence += evidence("no_tls", "No HTTPS", "The URL does not use HTTPS. HTTPS presence alone would not prove the destination is legitimate.", 8)
        }
        if (isIpv4 || isIpv6) {
            evidence += evidence("ip_host", "IP address host", "The URL points directly to an IP address. This can be legitimate, but the destination identity is not established.", 18)
        }
        if (unicodeHost || host.contains("xn--")) {
            evidence += evidence("internationalized_host", "Internationalized or punycode host", "Unicode or punycode host labels can resemble other domains. The domain was not contacted.", 20)
        }
        val port = explicitPort(uri.rawAuthority)
        if (port != null && port !in setOf(80, 443)) {
            evidence += evidence("unusual_port", "Unusual URL port", "The URL uses a non-standard web port.", 10)
        }
        if (!isIpv4 && !isIpv6 && host.count { it == '.' } >= 4) {
            evidence += evidence("deep_subdomain", "Deep subdomain chain", "The host has many subdomain labels; this does not by itself establish maliciousness.", 8)
        }
        if (SHORTENERS.contains(host)) {
            evidence += evidence("shortened_destination", "Shortened destination", "This known shortener hides the final destination. It was not resolved while offline.", 25)
        }
        if (containsSuspiciousTerms(trimmed)) {
            evidence += evidence("suspicious_url_terms", "Sensitive-action URL terms", "The URL contains account, credential, payment, or urgency terms that need context.", 12)
        }
        if (hasBrandImpersonation(host)) {
            evidence += evidence("brand_lookalike", "Possible brand impersonation", "A brand-like label appears outside the locally recognized official domain pattern.", 25)
        }
        if (uri.path.orEmpty().endsWith(".apk", ignoreCase = true) || APK_TERMS.any { uri.path.orEmpty().contains(it, true) }) {
            evidence += evidence("app_download", "Application download path", "The URL appears to lead to an Android application download. AgisNet did not download or inspect the file.", 25)
        }
        if (hasExternalRedirect(uri)) {
            evidence += evidence("external_redirect_parameter", "Possible external redirect", "A URL parameter contains a different web destination. Redirects were not followed.", 15)
        }
        if (uri.rawQuery.orEmpty().length > 512) {
            evidence += evidence("long_query", "Long query string", "The URL contains an unusually long query string that was not decoded or executed.", 8)
        }

        return QrRiskScorer.classify(
            rawContent = trimmed,
            payloadKind = QrPayloadKind.WEBSITE,
            evidence = evidence,
            threatMatch = threatMatch,
            threatDatabaseUpdatedAtMillis = threatDatabaseUpdatedAtMillis,
        )
    }

    private fun evidence(code: String, title: String, detail: String, weight: Int) =
        QrEvidence(code, title, detail, weight = weight)

    private fun extractHost(uri: URI): String? {
        uri.host?.let { return it.trim('[', ']') }
        val authority = uri.rawAuthority ?: return null
        val hostAndPort = authority.substringAfterLast('@')
        if (hostAndPort.startsWith("[")) return hostAndPort.substringBefore(']')
        return hostAndPort.substringBeforeLast(':').takeIf { suffix ->
            hostAndPort.lastIndexOf(':') > 0 && hostAndPort.substringAfterLast(':').toIntOrNull() != null
        } ?: hostAndPort
    }

    private fun explicitPort(authority: String?): Int? {
        if (authority.isNullOrBlank()) return null
        val hostAndPort = authority.substringAfterLast('@')
        if (hostAndPort.startsWith("[")) return hostAndPort.substringAfter(']', "").removePrefix(":").toIntOrNull()
        return hostAndPort.substringAfterLast(':').toIntOrNull().takeIf { hostAndPort.contains(':') }
    }

    private fun containsSuspiciousTerms(value: String): Boolean {
        var decoded = value.lowercase(Locale.ROOT)
        repeat(2) {
            decoded = runCatching { URLDecoder.decode(decoded, Charsets.UTF_8.name()) }.getOrDefault(decoded)
        }
        return SUSPICIOUS_TERMS.any(decoded::contains)
    }

    private fun hasExternalRedirect(uri: URI): Boolean {
        val sourceDomain = registrableDomain(extractHost(uri)?.lowercase(Locale.ROOT) ?: return false)
        val query = runCatching { URLDecoder.decode(uri.rawQuery.orEmpty(), Charsets.UTF_8.name()) }.getOrDefault(uri.rawQuery.orEmpty())
        return query.split('&').any { component ->
            val key = component.substringBefore('=').lowercase(Locale.ROOT)
            if (key !in REDIRECT_KEYS) return@any false
            val value = component.substringAfter('=', "")
            val candidate = runCatching { URI(value) }.getOrNull()
            val targetHost = candidate?.host ?: return@any false
            registrableDomain(targetHost.lowercase(Locale.ROOT)) != sourceDomain
        }
    }

    private fun hasBrandImpersonation(host: String): Boolean {
        val labels = host.split('.').map { it.lowercase(Locale.ROOT) }
        val baseDomain = registrableDomain(host)
        for ((brand, officialDomains) in BRANDS) {
            if (officialDomains.any { host == it || host.endsWith(".$it") }) continue
            if (labels.any { label -> normalizeBrandLabel(label).contains(brand) }) return true
            if (normalizeBrandLabel(baseDomain.substringBefore('.')).contains(brand)) return true
        }
        return false
    }

    private fun normalizeBrandLabel(value: String): String = value
        .replace('0', 'o')
        .replace('1', 'l')
        .replace('3', 'e')
        .replace('5', 's')
        .replace("-", "")

    private fun registrableDomain(host: String): String {
        val labels = host.trimEnd('.').split('.').filter { it.isNotBlank() }
        if (labels.size <= 2) return labels.joinToString(".")
        val suffix = labels.takeLast(2).joinToString(".")
        return if (MULTI_LABEL_SUFFIXES.contains(suffix) && labels.size >= 3) {
            labels.takeLast(3).joinToString(".")
        } else {
            labels.takeLast(2).joinToString(".")
        }
    }

    private val MULTI_LABEL_SUFFIXES = setOf("co.uk", "org.uk", "ac.uk", "com.au", "net.au", "co.in", "firm.in", "com.br", "co.jp", "co.nz")
    private val SHORTENERS = setOf("bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "rb.gy", "cutt.ly", "tiny.cc")
    private val SUSPICIOUS_TERMS = listOf("login", "verify", "secure", "account", "password", "reset", "wallet", "bank", "payment", "kyc", "claim", "reward", "prize", "urgent")
    private val REDIRECT_KEYS = setOf("redirect", "redirect_url", "url", "next", "target", "return", "returnto", "continue", "dest", "destination")
    private val APK_TERMS = listOf(".apk", "/download-app", "/install-app")
    private val IPV4 = Regex("""^(?:\d{1,3}\.){3}\d{1,3}$""")
    private val BRANDS = mapOf(
        "google" to setOf("google.com", "google.co.in"),
        "paypal" to setOf("paypal.com"),
        "amazon" to setOf("amazon.com", "amazon.in"),
        "microsoft" to setOf("microsoft.com", "live.com", "outlook.com"),
        "apple" to setOf("apple.com", "icloud.com"),
        "whatsapp" to setOf("whatsapp.com"),
        "facebook" to setOf("facebook.com", "fb.com"),
        "instagram" to setOf("instagram.com"),
        "phonepe" to setOf("phonepe.com"),
        "paytm" to setOf("paytm.com"),
    )
}
