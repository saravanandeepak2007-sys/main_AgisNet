package com.agisnet.data.qr.intel

import com.agisnet.data.qr.QrThreatMatchType
import java.net.IDN
import java.net.URI
import java.util.Locale

data class QrUrlMatchCandidate(
    val indicator: String,
    val matchType: QrThreatMatchType,
)

/**
 * Version 1 matching policy for AgisNet-owned signed snapshots.
 * Exact URL keys are `url:<normalized URL>`; domain keys are `domain:<ASCII host>`.
 * A domain key matches that hostname only, across schemes, ports and paths; it does not match subdomains.
 */
object QrUrlMatchPolicy {
    fun candidates(rawUrl: String): List<QrUrlMatchCandidate> {
        val trimmed = rawUrl.trim()
        val uri = runCatching { URI(trimmed).normalize() }.getOrNull() ?: return emptyList()
        val scheme = uri.scheme?.lowercase(Locale.ROOT)?.takeIf { it == "http" || it == "https" } ?: return emptyList()
        val authority = uri.rawAuthority ?: return emptyList()
        val hostAndPort = authority.substringAfterLast('@')
        val hostRaw: String
        val port: Int?
        if (hostAndPort.startsWith("[")) {
            val closing = hostAndPort.indexOf(']')
            if (closing <= 1) return emptyList()
            hostRaw = hostAndPort.substring(1, closing)
            val portText = hostAndPort.substring(closing + 1)
            if (portText.isNotEmpty() && !portText.startsWith(':')) return emptyList()
            port = when {
                portText.isEmpty() -> null
                portText.length == 1 -> return emptyList()
                else -> portText.substring(1).toIntOrNull() ?: return emptyList()
            }
        } else {
            val colon = hostAndPort.lastIndexOf(':')
            if (colon >= 0 && hostAndPort.indexOf(':') == colon) {
                val portText = hostAndPort.substring(colon + 1)
                if (portText.isEmpty()) return emptyList()
                port = portText.toIntOrNull() ?: return emptyList()
                hostRaw = hostAndPort.substring(0, colon)
            } else {
                port = null
                hostRaw = hostAndPort
            }
        }
        if (hostRaw.isBlank()) return emptyList()
        if (port != null && port !in 1..65535) return emptyList()
        val host = if (hostRaw.contains(':')) {
            hostRaw.lowercase(Locale.ROOT)
        } else {
            runCatching { IDN.toASCII(hostRaw, IDN.USE_STD3_ASCII_RULES).lowercase(Locale.ROOT).trimEnd('.') }
                .getOrNull()?.takeIf(String::isNotBlank) ?: return emptyList()
        }
        val displayHost = if (host.contains(':')) "[$host]" else host
        val effectivePort = port?.takeUnless { (scheme == "http" && it == 80) || (scheme == "https" && it == 443) }
        val path = uri.rawPath.orEmpty().ifEmpty { "/" }
        val normalized = buildString {
            append(scheme).append("://").append(displayHost)
            effectivePort?.let { append(':').append(it) }
            append(path)
            uri.rawQuery?.let { append('?').append(it) }
        }
        val candidates = linkedSetOf(
            QrUrlMatchCandidate("url:$normalized", QrThreatMatchType.EXACT_URL),
            QrUrlMatchCandidate(normalized, QrThreatMatchType.LEGACY_EXACT_URL),
            QrUrlMatchCandidate("domain:$host", QrThreatMatchType.DOMAIN),
        )
        if (trimmed != normalized) candidates += QrUrlMatchCandidate(trimmed, QrThreatMatchType.LEGACY_EXACT_URL)
        return candidates.toList()
    }
}
