package com.agisnet.data.qr

import com.agisnet.data.qr.intel.QrLocalThreatLookup
import com.agisnet.data.qr.intel.QrThreatLookup
import com.agisnet.data.qr.intel.QrThreatDatabaseUnavailableReason
import kotlinx.coroutines.CancellationException

/** Runs the existing rules first, then optionally checks the local signed database. Never performs network I/O. */
class QrOfflineClassifier(private val threatLookup: QrThreatLookup?) {
    suspend fun classify(rawValue: String): QrShieldResult {
        val local = QrShieldEngine.classify(rawValue)
        val reputationUrl = when (local.payloadKind) {
            QrPayloadKind.WEBSITE -> local.rawContent
            QrPayloadKind.TEXT -> EMBEDDED_URL.find(local.rawContent)?.value
                ?.trimEnd('.', ',', ')', ']', '!', '?')
            else -> null
        }
        if (reputationUrl == null) {
            return local.copy(
                resultState = if (local.category == QrSecurityCategory.SUSPICIOUS || local.category == QrSecurityCategory.HIGH_RISK) {
                    QrResultState.SUSPICIOUS_LOCAL_INDICATORS
                } else {
                    QrResultState.ONLINE_VERIFICATION_NOT_PERFORMED
                },
                onlineVerificationState = QrOnlineVerificationState.NOT_PERFORMED,
                threatIntelligenceState = QrThreatIntelligenceState.NOT_APPLICABLE,
            )
        }

        val lookup = try {
            threatLookup?.lookupUrl(reputationUrl)
                ?: QrLocalThreatLookup.Unavailable(QrThreatDatabaseUnavailableReason.MISSING)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            QrLocalThreatLookup.Unavailable(QrThreatDatabaseUnavailableReason.LOOKUP_FAILED)
        }
        return when (lookup) {
            is QrLocalThreatLookup.Match -> {
                val match = lookup.result
                val matchedLabel = when (match.matchType) {
                    QrThreatMatchType.EXACT_URL -> "Exact normalized URL"
                    QrThreatMatchType.LEGACY_EXACT_URL -> "Exact URL (legacy snapshot format)"
                    QrThreatMatchType.DOMAIN -> "Exact hostname domain"
                }
                val classified = QrShieldEngine.classify(local.rawContent, match)
                classified.copy(
                    summary = "${classified.summary} $matchedLabel match from '${match.source}' (database timestamp ${match.updatedAtMillis ?: "unknown"}); online verification was not performed.",
                    threatIntelligenceState = QrThreatIntelligenceState.CURRENT,
                    evidence = classified.evidence + QrEvidence(
                        code = "signed_threat_database_match",
                        title = "Signed threat database match",
                        detail = "$matchedLabel matched source '${match.source}' (database timestamp ${match.updatedAtMillis ?: "unknown"}).",
                        source = match.source,
                        authoritative = true,
                    ),
                )
            }
            QrLocalThreatLookup.NoMatch -> local.copy(
                resultState = if (local.category == QrSecurityCategory.SUSPICIOUS || local.category == QrSecurityCategory.HIGH_RISK) {
                    QrResultState.SUSPICIOUS_LOCAL_INDICATORS
                } else {
                    QrResultState.NO_KNOWN_THREAT_DETECTED
                },
                summary = if (local.category == QrSecurityCategory.SUSPICIOUS || local.category == QrSecurityCategory.HIGH_RISK) {
                    local.summary + " The current signed local threat database had no match; online verification was not performed."
                } else {
                    "No known threat was found by local rules or the current signed threat database. This is not a safety guarantee; online verification was not performed."
                },
                threatIntelligenceState = QrThreatIntelligenceState.CURRENT,
            )
            is QrLocalThreatLookup.Unavailable -> {
                val reasonText = when (lookup.reason) {
                    QrThreatDatabaseUnavailableReason.MISSING -> "missing"
                    QrThreatDatabaseUnavailableReason.EXPIRED -> "expired"
                    QrThreatDatabaseUnavailableReason.INVALID_URL -> "unavailable for this URL"
                    QrThreatDatabaseUnavailableReason.LOOKUP_FAILED -> "unavailable because a local lookup failed"
                }
                val hasLocalIndicators = local.category == QrSecurityCategory.SUSPICIOUS || local.category == QrSecurityCategory.HIGH_RISK
                local.copy(
                    resultState = when {
                        hasLocalIndicators -> QrResultState.SUSPICIOUS_LOCAL_INDICATORS
                        lookup.reason == QrThreatDatabaseUnavailableReason.EXPIRED -> QrResultState.THREAT_DATABASE_EXPIRED
                        else -> QrResultState.THREAT_INTELLIGENCE_UNAVAILABLE
                    },
                    summary = local.summary + " The signed threat database is $reasonText; online verification was not performed.",
                    threatIntelligenceState = if (lookup.reason == QrThreatDatabaseUnavailableReason.EXPIRED) {
                        QrThreatIntelligenceState.EXPIRED
                    } else {
                        QrThreatIntelligenceState.UNAVAILABLE
                    },
                )
            }
        }
    }

    private companion object {
        val EMBEDDED_URL = Regex("(?i)https?://[^\\s<>\\\"']+")
    }
}
