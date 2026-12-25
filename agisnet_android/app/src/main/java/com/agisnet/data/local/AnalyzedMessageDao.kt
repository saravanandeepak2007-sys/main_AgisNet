package com.agisnet.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface AnalyzedMessageDao {
    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertIfAbsent(message: AnalyzedMessageEntity): Long

    @Query("SELECT * FROM analyzed_messages ORDER BY receivedAtMillis DESC")
    fun observeAll(): Flow<List<AnalyzedMessageEntity>>

    @Query("SELECT * FROM analyzed_messages WHERE id = :id LIMIT 1")
    fun observeById(id: String): Flow<AnalyzedMessageEntity?>

    @Query("SELECT * FROM analyzed_messages WHERE id = :id LIMIT 1")
    suspend fun getById(id: String): AnalyzedMessageEntity?

    @Query("SELECT COUNT(*) FROM analyzed_messages WHERE dedupeKey = :dedupeKey")
    suspend fun countByDedupeKey(dedupeKey: String): Int

    @Query("SELECT * FROM analyzed_messages WHERE dedupeKey = :dedupeKey LIMIT 1")
    suspend fun getByDedupeKey(dedupeKey: String): AnalyzedMessageEntity?

    @Query("UPDATE analyzed_messages SET status = :status, category = :category, riskScore = :riskScore, confidence = :confidence, riskLevel = :riskLevel, summary = :summary, errorKind = :errorKind, analyzedAtMillis = :analyzedAtMillis, analysisMode = :analysisMode WHERE id = :id")
    suspend fun updateAnalysis(
        id: String,
        status: com.agisnet.data.analysis.AnalysisStatus,
        category: com.agisnet.data.analysis.MessageCategory,
        riskScore: Int?,
        confidence: Double?,
        riskLevel: String?,
        summary: String?,
        errorKind: String?,
        analyzedAtMillis: Long?,
        analysisMode: com.agisnet.data.offline.AnalysisMode = com.agisnet.data.offline.AnalysisMode.ONLINE_CLOUD,
    )

    @Query("DELETE FROM analyzed_messages WHERE id = :id")
    suspend fun deleteById(id: String)

    @Query("DELETE FROM analyzed_messages")
    suspend fun deleteAll()

    @Query("SELECT * FROM analyzed_messages WHERE messageText NOT LIKE 'encv1:%' OR (sender IS NOT NULL AND sender NOT LIKE 'encv1:%')")
    suspend fun getRowsNeedingEncryption(): List<AnalyzedMessageEntity>

    @Query("UPDATE analyzed_messages SET messageText = :messageText, sender = :sender WHERE id = :id AND (messageText NOT LIKE 'encv1:%' OR (sender IS NOT NULL AND sender NOT LIKE 'encv1:%'))")
    suspend fun updateEncryptedFieldsIfLegacy(id: String, messageText: String, sender: String?): Int
}
