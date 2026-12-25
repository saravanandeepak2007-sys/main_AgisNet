package com.agisnet.data.local

import com.agisnet.data.qr.QrShieldResult
import kotlinx.coroutines.flow.Flow
import java.util.UUID

class QrScanHistoryRepository(private val dao: QrScanHistoryDao) {
    fun observeRecent(): Flow<List<QrScanEntity>> = dao.observeRecent()

    suspend fun save(result: QrShieldResult, scannedAtMillis: Long) {
        dao.insert(
            QrScanEntity(
                id = UUID.randomUUID().toString(),
                payloadKind = result.payloadKind.name,
                category = result.category.name,
                summary = result.summary,
                evidenceCodes = result.evidence.joinToString(",") { it.code },
                scannedAtMillis = scannedAtMillis,
                riskScore = result.riskScore,
                confidence = result.confidence.name,
                verificationStatus = result.verificationStatus.name,
                analysisMode = result.analysisMode.name,
                threatSource = result.threatSource,
                threatDatabaseUpdatedAtMillis = result.threatDatabaseUpdatedAtMillis,
            ),
        )
    }

    suspend fun clearAll() = dao.clearAll()
}
