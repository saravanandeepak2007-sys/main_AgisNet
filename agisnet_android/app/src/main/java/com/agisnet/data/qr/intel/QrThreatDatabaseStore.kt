package com.agisnet.data.qr.intel

import androidx.room.Dao
import androidx.room.Entity
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.Transaction
import com.agisnet.data.qr.QrThreatMatch
import com.agisnet.data.qr.QrThreatMatchType
import kotlinx.coroutines.CancellationException

@Entity(tableName = "qr_threat_indicators")
data class QrThreatIndicatorEntity(
    @PrimaryKey val canonicalUrlSha256: String,
)

@Entity(tableName = "qr_threat_database_metadata")
data class QrThreatDatabaseMetadataEntity(
    @PrimaryKey val singletonId: Int = 1,
    val databaseVersion: Long,
    val sourceId: String,
    val generatedAtMillis: Long,
    val expiresAtMillis: Long,
    val installedAtMillis: Long,
)

@Dao
interface QrThreatDatabaseDao {
    @Query("SELECT * FROM qr_threat_database_metadata WHERE singletonId = 1")
    suspend fun metadata(): QrThreatDatabaseMetadataEntity?

    @Query("SELECT EXISTS(SELECT 1 FROM qr_threat_indicators WHERE canonicalUrlSha256 = :hash)")
    suspend fun containsHash(hash: String): Boolean

    @Query("DELETE FROM qr_threat_indicators")
    suspend fun clearIndicators()

    @Insert(onConflict = OnConflictStrategy.ABORT)
    suspend fun insertIndicators(indicators: List<QrThreatIndicatorEntity>)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun setMetadata(metadata: QrThreatDatabaseMetadataEntity)

    @Transaction
    suspend fun replaceSnapshotIfNewer(
        metadata: QrThreatDatabaseMetadataEntity,
        indicators: List<QrThreatIndicatorEntity>,
    ): Boolean {
        val current = metadata()
        if (current != null && metadata.databaseVersion <= current.databaseVersion) return false
        clearIndicators()
        if (indicators.isNotEmpty()) insertIndicators(indicators)
        setMetadata(metadata)
        return true
    }
}

interface QrThreatSnapshotSource {
    /** The ID must match the signed snapshot's sourceId and an operator-approved source allowlist. */
    val sourceId: String
    suspend fun downloadSnapshot(): ByteArray
}

sealed interface QrThreatDatabaseUpdateResult {
    data class Updated(val version: Long, val indicatorCount: Int) : QrThreatDatabaseUpdateResult
    data class Rejected(val code: String) : QrThreatDatabaseUpdateResult
}

sealed interface QrLocalThreatLookup {
    data class Match(val result: QrThreatMatch) : QrLocalThreatLookup
    data object NoMatch : QrLocalThreatLookup
    data class Unavailable(val reason: QrThreatDatabaseUnavailableReason) : QrLocalThreatLookup
}

enum class QrThreatDatabaseUnavailableReason {
    MISSING,
    EXPIRED,
    INVALID_URL,
    LOOKUP_FAILED,
}

interface QrThreatLookup {
    suspend fun lookupUrl(rawUrl: String): QrLocalThreatLookup
}

/** Only sources explicitly allowlisted by the caller can update the database. */
class QrThreatDatabaseStore(
    private val dao: QrThreatDatabaseDao,
    private val verifier: SignedQrThreatSnapshotVerifier,
    private val allowedSourceId: String,
    private val clock: () -> Long = System::currentTimeMillis,
) : QrThreatLookup {
    suspend fun updateFrom(source: QrThreatSnapshotSource): QrThreatDatabaseUpdateResult {
        if (source.sourceId != allowedSourceId) return QrThreatDatabaseUpdateResult.Rejected("source_not_authorized")
        val bytes = try {
            source.downloadSnapshot()
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            return QrThreatDatabaseUpdateResult.Rejected("source_unavailable")
        }
        if (bytes.isEmpty() || bytes.size > SignedQrThreatSnapshotVerifier.MAX_ENVELOPE_BYTES) {
            return QrThreatDatabaseUpdateResult.Rejected("snapshot_size_invalid")
        }
        val payload = try {
            verifier.verify(bytes).payload
        } catch (error: InvalidQrThreatSnapshot) {
            return QrThreatDatabaseUpdateResult.Rejected(error.message ?: "snapshot_invalid")
        } catch (_: Exception) {
            return QrThreatDatabaseUpdateResult.Rejected("snapshot_invalid")
        }
        val now = clock()
        if (payload.sourceId != source.sourceId) return QrThreatDatabaseUpdateResult.Rejected("snapshot_source_mismatch")
        if (payload.generatedAtMillis > now + MAX_CLOCK_SKEW_MILLIS || payload.expiresAtMillis <= now) {
            return QrThreatDatabaseUpdateResult.Rejected("snapshot_expired_or_future")
        }
        val current = try {
            dao.metadata()
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            return QrThreatDatabaseUpdateResult.Rejected("database_read_failed")
        }
        if (current != null && payload.databaseVersion <= current.databaseVersion) {
            return QrThreatDatabaseUpdateResult.Rejected("snapshot_version_replay")
        }
        val indicators = payload.canonicalUrlSha256.map(::QrThreatIndicatorEntity)
        try {
            val installed = dao.replaceSnapshotIfNewer(
                QrThreatDatabaseMetadataEntity(
                    databaseVersion = payload.databaseVersion,
                    sourceId = payload.sourceId,
                    generatedAtMillis = payload.generatedAtMillis,
                    expiresAtMillis = payload.expiresAtMillis,
                    installedAtMillis = now,
                ),
                indicators,
            )
            if (!installed) return QrThreatDatabaseUpdateResult.Rejected("snapshot_version_replay")
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            return QrThreatDatabaseUpdateResult.Rejected("snapshot_atomic_install_failed")
        }
        return QrThreatDatabaseUpdateResult.Updated(payload.databaseVersion, indicators.size)
    }

    override suspend fun lookupUrl(rawUrl: String): QrLocalThreatLookup {
        val metadata = try {
            dao.metadata()
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            return QrLocalThreatLookup.Unavailable(QrThreatDatabaseUnavailableReason.LOOKUP_FAILED)
        } ?: return QrLocalThreatLookup.Unavailable(QrThreatDatabaseUnavailableReason.MISSING)
        if (metadata.expiresAtMillis <= clock()) return QrLocalThreatLookup.Unavailable(QrThreatDatabaseUnavailableReason.EXPIRED)
        val candidates = QrUrlMatchPolicy.candidates(rawUrl)
        if (candidates.isEmpty()) return QrLocalThreatLookup.Unavailable(QrThreatDatabaseUnavailableReason.INVALID_URL)
        for (candidate in candidates) {
            val hash = SignedQrThreatSnapshotVerifier.sha256Hex(candidate.indicator)
            val contains = try {
                dao.containsHash(hash)
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                return QrLocalThreatLookup.Unavailable(QrThreatDatabaseUnavailableReason.LOOKUP_FAILED)
            }
            if (contains) {
                return QrLocalThreatLookup.Match(
                    QrThreatMatch(metadata.sourceId, hash, metadata.generatedAtMillis, candidate.matchType),
                )
            }
        }
        return QrLocalThreatLookup.NoMatch
    }

    /** Retained for call compatibility; input is interpreted by the v1 URL match policy. */
    suspend fun lookupCanonicalUrl(canonicalUrl: String): QrLocalThreatLookup = lookupUrl(canonicalUrl)

    companion object {
        private const val MAX_CLOCK_SKEW_MILLIS = 5 * 60 * 1000L
    }
}
