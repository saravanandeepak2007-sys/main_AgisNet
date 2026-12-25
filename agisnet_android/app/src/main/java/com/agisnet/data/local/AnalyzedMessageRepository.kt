package com.agisnet.data.local

import com.agisnet.data.analysis.AnalysisExecutionResult
import com.agisnet.data.analysis.AnalysisStatus
import com.agisnet.data.analysis.MessageCategory
import com.agisnet.data.analysis.MessageSource
import com.agisnet.data.offline.AnalysisMode
import com.agisnet.data.offline.OfflineAnalysisResult
import com.agisnet.data.security.MessageFieldProtector
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import java.security.MessageDigest
import java.util.UUID

class AnalyzedMessageRepository(
    private val dao: AnalyzedMessageDao,
    private val fieldProtector: MessageFieldProtector? = null,
) {
    fun observeAll(): Flow<List<AnalyzedMessageEntity>> = dao.observeAll().map { rows ->
        rows.map(::decryptForRead)
    }

    fun observeById(id: String): Flow<AnalyzedMessageEntity?> = dao.observeById(id).map { row ->
        row?.let(::decryptForRead)
    }

    suspend fun getById(id: String): AnalyzedMessageEntity? = dao.getById(id)?.let(::decryptForRead)

    suspend fun createPending(
        source: MessageSource,
        messageText: String,
        sender: String?,
        receivedAtMillis: Long,
        dedupeKey: String,
    ): AnalyzedMessageEntity? {
        val existing = dao.getByDedupeKey(dedupeKey)
        if (existing != null) return decryptForRead(existing)
        val entity = AnalyzedMessageEntity(
            id = UUID.randomUUID().toString(),
            source = source,
            sender = encryptForWrite(sender),
            messageText = encryptForWrite(messageText).orEmpty(),
            receivedAtMillis = receivedAtMillis,
            analyzedAtMillis = null,
            status = AnalysisStatus.PENDING,
            category = MessageCategory.UNKNOWN,
            riskScore = null,
            confidence = null,
            riskLevel = null,
            summary = null,
            errorKind = null,
            dedupeKey = dedupeKey,
        )
        val row = dao.insertIfAbsent(entity)
        return if (row == -1L) dao.getByDedupeKey(dedupeKey)?.let(::decryptForRead) else decryptForRead(entity)
    }

    suspend fun applyResult(id: String, result: AnalysisExecutionResult, analyzedAtMillis: Long) {
        when (result) {
            is AnalysisExecutionResult.Success -> dao.updateAnalysis(
                id = id,
                status = AnalysisStatus.COMPLETED,
                category = result.mapping.category,
                riskScore = result.mapping.riskScore,
                confidence = result.mapping.confidence,
                riskLevel = result.mapping.riskLevel,
                summary = result.mapping.summary,
                errorKind = null,
                analyzedAtMillis = analyzedAtMillis,
                analysisMode = AnalysisMode.ONLINE_CLOUD,
            )
            is AnalysisExecutionResult.Failure -> dao.updateAnalysis(
                id = id,
                status = AnalysisStatus.FAILED,
                category = MessageCategory.UNKNOWN,
                riskScore = null,
                confidence = null,
                riskLevel = null,
                summary = null,
                errorKind = result.kind.name,
                analyzedAtMillis = analyzedAtMillis,
                analysisMode = AnalysisMode.ONLINE_CLOUD,
            )
        }
    }

    suspend fun saveOfflineRulesResult(
        source: MessageSource,
        messageText: String,
        sender: String?,
        receivedAtMillis: Long,
        dedupeKey: String,
        result: OfflineAnalysisResult,
        analyzedAtMillis: Long,
    ): AnalyzedMessageEntity {
        val existing = dao.getByDedupeKey(dedupeKey)
        if (existing != null) {
            val updated = existing.copy(
                status = AnalysisStatus.COMPLETED,
                category = result.category,
                riskScore = null,
                confidence = null,
                riskLevel = null,
                summary = result.summary,
                errorKind = null,
                analyzedAtMillis = analyzedAtMillis,
                analysisMode = AnalysisMode.OFFLINE_LOCAL_RULES,
            )
            dao.updateAnalysis(
                id = existing.id,
                status = AnalysisStatus.COMPLETED,
                category = result.category,
                riskScore = null,
                confidence = null,
                riskLevel = null,
                summary = result.summary,
                errorKind = null,
                analyzedAtMillis = analyzedAtMillis,
                analysisMode = AnalysisMode.OFFLINE_LOCAL_RULES,
            )
            return decryptForRead(updated)
        }

        val entity = AnalyzedMessageEntity(
            id = UUID.randomUUID().toString(),
            source = source,
            sender = encryptForWrite(sender),
            messageText = encryptForWrite(messageText).orEmpty(),
            receivedAtMillis = receivedAtMillis,
            analyzedAtMillis = analyzedAtMillis,
            status = AnalysisStatus.COMPLETED,
            category = result.category,
            riskScore = null,
            confidence = null,
            riskLevel = null,
            summary = result.summary,
            errorKind = null,
            dedupeKey = dedupeKey,
            analysisMode = AnalysisMode.OFFLINE_LOCAL_RULES,
        )
        val row = dao.insertIfAbsent(entity)
        return if (row == -1L) {
            dao.getByDedupeKey(dedupeKey)?.let(::decryptForRead) ?: decryptForRead(entity)
        } else {
            decryptForRead(entity)
        }
    }

    suspend fun migrateLegacyPlaintextRows(): Int {
        val protector = fieldProtector ?: return 0
        var migrated = 0
        for (row in dao.getRowsNeedingEncryption()) {
            val messageEncrypted = protector.isEncrypted(row.messageText)
            val senderEncrypted = protector.isEncrypted(row.sender)
            if (messageEncrypted && (row.sender == null || senderEncrypted)) continue
            val encryptedMessage = if (messageEncrypted) row.messageText else protector.encrypt(row.messageText).orEmpty()
            val encryptedSender = if (senderEncrypted || row.sender == null) row.sender else protector.encrypt(row.sender)
            if (encryptedMessage == row.messageText && encryptedSender == row.sender) continue
            migrated += dao.updateEncryptedFieldsIfLegacy(row.id, encryptedMessage, encryptedSender)
        }
        return migrated
    }

    suspend fun deleteById(id: String) = dao.deleteById(id)

    suspend fun clearAll() = dao.deleteAll()

    private fun encryptForWrite(value: String?): String? {
        val protector = fieldProtector ?: return value
        return protector.encrypt(value)
    }

    private fun decryptForRead(entity: AnalyzedMessageEntity): AnalyzedMessageEntity {
        val protector = fieldProtector ?: return entity
        return entity.copy(
            messageText = protector.decryptOrLegacy(entity.messageText).orEmpty(),
            sender = protector.decryptOrLegacy(entity.sender),
        )
    }

    companion object {
        fun dedupeKey(
            source: MessageSource,
            sender: String?,
            messageText: String,
            receivedAtMillis: Long? = null,
        ): String {
            val normalized = "${source.name}|${sender.orEmpty().trim()}|${messageText.trim()}|${receivedAtMillis ?: ""}"
            val digest = MessageDigest.getInstance("SHA-256").digest(normalized.toByteArray())
            return digest.joinToString("") { "%02x".format(it) }
        }
    }
}
