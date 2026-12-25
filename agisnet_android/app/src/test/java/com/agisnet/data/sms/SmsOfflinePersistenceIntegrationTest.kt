package com.agisnet.data.sms

import com.agisnet.data.analysis.AnalysisStatus
import com.agisnet.data.analysis.MessageCategory
import com.agisnet.data.analysis.MessageSource
import com.agisnet.data.connectivity.ConnectivityState
import com.agisnet.data.local.AnalyzedMessageDao
import com.agisnet.data.local.AnalyzedMessageEntity
import com.agisnet.data.local.AnalyzedMessageRepository
import com.agisnet.data.offline.AnalysisMode
import com.agisnet.data.offline.LocalRulesEngine
import com.agisnet.data.offline.OfflineAnalysisResult
import com.agisnet.data.security.MessageFieldProtector
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Integration-style JVM test over the real SMS offline production path:
 * SmsAnalysisProcessor + real AnalyzedMessageRepository + real LocalRulesEngine + fake DAO/protector.
 *
 * This does NOT exercise Android Room/SQLite, SQLCipher/Keystore-at-rest encryption, or migrations.
 * It verifies the repository/DAO boundary and routing/persistence behavior with synthetic data only.
 */
class SmsOfflinePersistenceIntegrationTest {
    private class InMemoryDao : AnalyzedMessageDao {
        val rows = linkedMapOf<String, AnalyzedMessageEntity>()

        override suspend fun insertIfAbsent(message: AnalyzedMessageEntity): Long {
            if (rows.containsKey(message.id) || rows.values.any { it.dedupeKey == message.dedupeKey }) return -1L
            rows[message.id] = message
            return 1L
        }

        override fun observeAll(): Flow<List<AnalyzedMessageEntity>> = flowOf(rows.values.toList())
        override fun observeById(id: String): Flow<AnalyzedMessageEntity?> = flowOf(rows[id])
        override suspend fun getById(id: String): AnalyzedMessageEntity? = rows[id]
        override suspend fun countByDedupeKey(dedupeKey: String): Int = rows.values.count { it.dedupeKey == dedupeKey }
        override suspend fun getByDedupeKey(dedupeKey: String): AnalyzedMessageEntity? =
            rows.values.firstOrNull { it.dedupeKey == dedupeKey }

        override suspend fun updateAnalysis(
            id: String,
            status: AnalysisStatus,
            category: MessageCategory,
            riskScore: Int?,
            confidence: Double?,
            riskLevel: String?,
            summary: String?,
            errorKind: String?,
            analyzedAtMillis: Long?,
            analysisMode: AnalysisMode,
        ) {
            val current = rows[id] ?: return
            rows[id] = current.copy(
                status = status,
                category = category,
                riskScore = riskScore,
                confidence = confidence,
                riskLevel = riskLevel,
                summary = summary,
                errorKind = errorKind,
                analyzedAtMillis = analyzedAtMillis,
                analysisMode = analysisMode,
            )
        }

        override suspend fun deleteById(id: String) { rows.remove(id) }
        override suspend fun deleteAll() { rows.clear() }
        override suspend fun getRowsNeedingEncryption(): List<AnalyzedMessageEntity> =
            rows.values.filter { !it.messageText.startsWith("encv1:") || (it.sender != null && !it.sender.startsWith("encv1:")) }

        override suspend fun updateEncryptedFieldsIfLegacy(id: String, messageText: String, sender: String?): Int {
            val current = rows[id] ?: return 0
            val needs = !current.messageText.startsWith("encv1:") || (current.sender != null && !current.sender.startsWith("encv1:"))
            if (!needs) return 0
            rows[id] = current.copy(messageText = messageText, sender = sender)
            return 1
        }
    }

    private class FakeProtector : MessageFieldProtector {
        override fun encrypt(value: String?): String? = value?.let { "encv1:test:$it" }
        override fun decryptOrLegacy(value: String?): String? = when {
            value == null -> null
            value.startsWith("encv1:test:") -> value.removePrefix("encv1:test:")
            value.startsWith("encv1:") -> "[Protected content unavailable]"
            else -> value
        }

        override fun isEncrypted(value: String?): Boolean = value?.startsWith("encv1:") == true
    }

    @Test
    fun confirmedOfflineSmsPersistsLocalResultThroughRealRepositoryWithoutBackend() = runBlocking {
        val dao = InMemoryDao()
        val repository = AnalyzedMessageRepository(dao, FakeProtector())
        val engine = LocalRulesEngine()
        var backendCalls = 0

        val sender = "synthetic-sender"
        val body = "URGENT: Your account is temporarily restricted. Verify immediately at http://example.invalid/verify"
        val receivedAt = 1_700_000_000_000L
        val dedupeKey = AnalyzedMessageRepository.dedupeKey(MessageSource.SMS, sender, body, receivedAt)
        val pending = repository.createPending(
            source = MessageSource.SMS,
            messageText = body,
            sender = sender,
            receivedAtMillis = receivedAt,
            dedupeKey = dedupeKey,
        )
        assertNotNull(pending)
        val recordId = pending!!.id

        // Receiver stores encrypted fields before worker runs.
        val storedPending = dao.getById(recordId)
        assertNotNull(storedPending)
        assertTrue(storedPending!!.messageText.startsWith("encv1:"))
        assertTrue(storedPending.sender!!.startsWith("encv1:"))

        val processor = SmsAnalysisProcessor(
            getRecord = repository::getById,
            protectionEnabled = { true },
            getBackendUrl = { "https://backend.invalid" },
            analyze = { _, _ ->
                backendCalls++
                error("backend must not be called for confirmed-offline SMS")
            },
            persistResult = { id, result -> repository.applyResult(id, result, 1_700_000_000_100L) },
            connectivityState = { ConnectivityState.OFFLINE },
            offlineEngine = engine,
            persistOfflineResult = { id, offlineResult: OfflineAnalysisResult ->
                val record = repository.getById(id) ?: error("missing record")
                repository.saveOfflineRulesResult(
                    source = record.source,
                    messageText = record.messageText,
                    sender = record.sender,
                    receivedAtMillis = record.receivedAtMillis,
                    dedupeKey = record.dedupeKey,
                    result = offlineResult,
                    analyzedAtMillis = 1_700_000_000_200L,
                )
            },
        )

        val outcome = processor.process(recordId, attempt = 0)
        assertEquals(SmsProcessingOutcome.Finished, outcome)
        assertEquals(0, backendCalls)

        val saved = repository.getById(recordId)
        assertNotNull(saved)
        assertEquals(AnalysisStatus.COMPLETED, saved!!.status)
        assertEquals(MessageCategory.SUSPICIOUS, saved.category)
        assertEquals(AnalysisMode.OFFLINE_LOCAL_RULES, saved.analysisMode)
        assertNull(saved.riskScore)
        assertNull(saved.confidence)
        assertNull(saved.riskLevel)
        assertNull(saved.errorKind)
        assertTrue(saved.summary?.contains("local rules", ignoreCase = true) == true)
        assertEquals(body, saved.messageText)
        assertEquals(sender, saved.sender)

        val daoRow = dao.getById(recordId)
        assertNotNull(daoRow)
        assertTrue("stored message should remain encrypted at DAO boundary", daoRow!!.messageText.startsWith("encv1:"))
        assertTrue("stored sender should remain encrypted at DAO boundary", daoRow.sender!!.startsWith("encv1:"))
        assertEquals(1, dao.rows.size)

        // Reprocessing the same completed record must not create duplicates or call backend.
        val secondOutcome = processor.process(recordId, attempt = 0)
        assertEquals(SmsProcessingOutcome.Finished, secondOutcome)
        assertEquals(0, backendCalls)
        assertEquals(1, dao.rows.size)
        assertEquals(1, dao.rows.size)

        // Duplicate pending insert for the same dedupe key is ignored.
        val duplicate = repository.createPending(
            source = MessageSource.SMS,
            messageText = body,
            sender = sender,
            receivedAtMillis = receivedAt,
            dedupeKey = dedupeKey,
        )
        assertEquals(recordId, duplicate?.id)
        assertEquals(1, dao.rows.size)
    }
}
