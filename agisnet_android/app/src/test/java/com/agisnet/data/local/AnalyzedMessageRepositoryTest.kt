package com.agisnet.data.local

import com.agisnet.data.analysis.AnalysisExecutionResult
import com.agisnet.data.analysis.AnalysisMapping
import com.agisnet.data.analysis.AnalysisStatus
import com.agisnet.data.analysis.FailureKind
import com.agisnet.data.analysis.MessageCategory
import com.agisnet.data.analysis.MessageSource
import com.agisnet.data.api.AnalysisResponseDto
import com.agisnet.data.security.MessageFieldProtector
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import java.security.GeneralSecurityException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class AnalyzedMessageRepositoryTest {
    private class FakeDao : AnalyzedMessageDao {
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
        override suspend fun getByDedupeKey(dedupeKey: String): AnalyzedMessageEntity? = rows.values.firstOrNull { it.dedupeKey == dedupeKey }

        override suspend fun updateAnalysis(
            id: String,
            status: com.agisnet.data.analysis.AnalysisStatus,
            category: MessageCategory,
            riskScore: Int?,
            confidence: Double?,
            riskLevel: String?,
            summary: String?,
            errorKind: String?,
            analyzedAtMillis: Long?,
            analysisMode: com.agisnet.data.offline.AnalysisMode,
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

    private class FailingProtector : MessageFieldProtector {
        override fun encrypt(value: String?): String? {
            if (value == null) return null
            throw GeneralSecurityException("Keystore unavailable")
        }

        override fun decryptOrLegacy(value: String?): String? = value
        override fun isEncrypted(value: String?): Boolean = value?.startsWith("encv1:") == true
    }

    @Test
    fun duplicateMessagesReuseTheSameLocalRecord() = runBlocking {
        val dao = FakeDao()
        val repository = AnalyzedMessageRepository(dao)
        val key = AnalyzedMessageRepository.dedupeKey(MessageSource.SHARE, null, "  same text  ")

        val first = repository.createPending(MessageSource.SHARE, "same text", null, 100L, key)
        assertNotNull(first)
        val second = repository.createPending(MessageSource.SHARE, "  same text  ", null, 200L, key)

        assertEquals(1, dao.rows.size)
        assertEquals(first?.id, second?.id)
        assertEquals(AnalysisStatus.PENDING, second?.status)
    }

    @Test
    fun duplicateIncomingSmsReusesOneLocalRecord() = runBlocking {
        val dao = FakeDao()
        val repository = AnalyzedMessageRepository(dao)
        val key = AnalyzedMessageRepository.dedupeKey(MessageSource.SMS, "sender", "same message", receivedAtMillis = 100L)

        val first = repository.createPending(MessageSource.SMS, "same message", "sender", 100L, key)
        val duplicate = repository.createPending(MessageSource.SMS, "same message", "sender", 100L, key)

        assertEquals(1, dao.rows.size)
        assertEquals(first?.id, duplicate?.id)
        assertEquals(AnalysisStatus.PENDING, duplicate?.status)
    }

    @Test
    fun encryptionFailureDoesNotPersistPlaintextRecord() {
        val dao = FakeDao()
        val repository = AnalyzedMessageRepository(dao, FailingProtector())

        assertThrows(GeneralSecurityException::class.java) {
            runBlocking {
                repository.createPending(
                    source = MessageSource.SMS,
                    messageText = "synthetic message",
                    sender = "synthetic sender",
                    receivedAtMillis = 100L,
                    dedupeKey = "synthetic-key",
                )
            }
        }

        assertTrue(dao.rows.isEmpty())
    }

    @Test
    fun senderIsPartOfTheLocalDedupeKey() {
        val withoutSender = AnalyzedMessageRepository.dedupeKey(MessageSource.SMS, null, "hello")
        val withSender = AnalyzedMessageRepository.dedupeKey(MessageSource.SMS, "sender-1", "hello")
        assertEquals(false, withoutSender == withSender)
    }

    @Test
    fun identicalSmsReceivedAtDifferentTimesAreNotTreatedAsDuplicates() {
        val first = AnalyzedMessageRepository.dedupeKey(MessageSource.SMS, "sender", "same message", receivedAtMillis = 100L)
        val duplicateDelivery = AnalyzedMessageRepository.dedupeKey(MessageSource.SMS, "sender", "same message", receivedAtMillis = 100L)
        val laterMessage = AnalyzedMessageRepository.dedupeKey(MessageSource.SMS, "sender", "same message", receivedAtMillis = 200L)

        assertEquals(first, duplicateDelivery)
        assertEquals(false, first == laterMessage)
    }

    @Test
    fun successfulAndFailedResultsAreStoredWithoutLocalScoring() = runBlocking {
        val dao = FakeDao()
        val repository = AnalyzedMessageRepository(dao)
        val key = AnalyzedMessageRepository.dedupeKey(MessageSource.MANUAL, null, "message")
        val record = repository.createPending(MessageSource.MANUAL, "message", null, 100L, key)!!
        val response = AnalysisResponseDto(
            contractVersion = "1.0",
            riskScore = 42,
            riskLevel = "medium",
            confidence = 0.8,
            confidenceLevel = "high",
            coverage = kotlinx.serialization.json.JsonObject(emptyMap()),
            primaryCategory = null,
            categoryScores = emptyMap(),
            reasons = emptyList(),
            summary = "synthetic result",
            recommendedActions = emptyList(),
            providerStatuses = emptyList(),
            floorsApplied = emptyList(),
            capsApplied = emptyList(),
            lowRiskAssurance = "reasonable",
        )
        repository.applyResult(
            record.id,
            AnalysisExecutionResult.Success(
                response,
                AnalysisMapping(MessageCategory.SUSPICIOUS, 42, 0.8, "medium", "synthetic result"),
            ),
            200L,
        )
        assertEquals(AnalysisStatus.COMPLETED, dao.rows[record.id]?.status)
        assertEquals(MessageCategory.SUSPICIOUS, dao.rows[record.id]?.category)
        assertEquals(42, dao.rows[record.id]?.riskScore)
        assertEquals("synthetic result", dao.rows[record.id]?.summary)

        repository.applyResult(record.id, AnalysisExecutionResult.Failure(FailureKind.NETWORK_FAILURE), 300L)
        assertEquals(AnalysisStatus.FAILED, dao.rows[record.id]?.status)
        assertEquals(MessageCategory.UNKNOWN, dao.rows[record.id]?.category)
        assertNull(dao.rows[record.id]?.riskScore)
        assertEquals("NETWORK_FAILURE", dao.rows[record.id]?.errorKind)
    }

    @Test
    fun deleteAndClearRemoveLocalRecords() = runBlocking {
        val dao = FakeDao()
        val repository = AnalyzedMessageRepository(dao)
        val first = repository.createPending(MessageSource.MANUAL, "first", null, 100L, AnalyzedMessageRepository.dedupeKey(MessageSource.MANUAL, null, "first"))!!
        val second = repository.createPending(MessageSource.SHARE, "second", null, 200L, AnalyzedMessageRepository.dedupeKey(MessageSource.SHARE, null, "second"))!!

        repository.deleteById(first.id)
        assertEquals(null, dao.rows[first.id])
        assertNotNull(dao.rows[second.id])

        repository.clearAll()
        assertEquals(0, dao.rows.size)
    }

    @Test
    fun encryptsSensitiveFieldsOnWriteAndDecryptsOnRead() = runBlocking {
        val dao = FakeDao()
        val repository = AnalyzedMessageRepository(dao, FakeProtector())
        val key = AnalyzedMessageRepository.dedupeKey(MessageSource.SMS, "sender", "secret", 100L)

        val created = repository.createPending(MessageSource.SMS, "secret", "sender", 100L, key)!!
        val stored = dao.getById(created.id)!!

        assertTrue(stored.messageText.startsWith("encv1:"))
        assertTrue(stored.sender!!.startsWith("encv1:"))
        assertEquals("secret", created.messageText)
        assertEquals("sender", created.sender)
        assertEquals("secret", repository.getById(created.id)?.messageText)
    }

    @Test
    fun legacyPlaintextRowsRemainReadableAndAreMigratedOnce() = runBlocking {
        val dao = FakeDao()
        dao.rows["legacy"] = AnalyzedMessageEntity(
            id = "legacy",
            source = MessageSource.SMS,
            sender = "plain-sender",
            messageText = "plain-message",
            receivedAtMillis = 1L,
            analyzedAtMillis = null,
            status = AnalysisStatus.COMPLETED,
            category = MessageCategory.NORMAL,
            riskScore = 1,
            confidence = 0.1,
            riskLevel = "low",
            summary = "ok",
            errorKind = null,
            dedupeKey = "legacy-key",
        )
        val repository = AnalyzedMessageRepository(dao, FakeProtector())

        val beforeMigration = repository.observeAll().first().single()
        assertEquals("plain-message", beforeMigration.messageText)
        assertEquals("plain-sender", beforeMigration.sender)

        assertEquals(1, repository.migrateLegacyPlaintextRows())
        val migrated = dao.getById("legacy")!!
        assertTrue(migrated.messageText.startsWith("encv1:"))
        assertTrue(migrated.sender!!.startsWith("encv1:"))
        assertEquals(0, repository.migrateLegacyPlaintextRows())
        assertEquals("plain-message", repository.getById("legacy")?.messageText)
    }
}
