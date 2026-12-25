package com.agisnet.data.local

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey
import com.agisnet.data.analysis.AnalysisStatus
import com.agisnet.data.analysis.MessageCategory
import com.agisnet.data.analysis.MessageSource
import com.agisnet.data.offline.AnalysisMode

@Entity(
    tableName = "analyzed_messages",
    indices = [Index(value = ["dedupeKey"], unique = true)],
)
data class AnalyzedMessageEntity(
    @PrimaryKey val id: String,
    val source: MessageSource,
    val sender: String?,
    val messageText: String,
    val receivedAtMillis: Long,
    val analyzedAtMillis: Long?,
    val status: AnalysisStatus,
    val category: MessageCategory,
    val riskScore: Int?,
    val confidence: Double?,
    val riskLevel: String?,
    val summary: String?,
    val errorKind: String?,
    val dedupeKey: String,
    @ColumnInfo(defaultValue = "'ONLINE_CLOUD'")
    val analysisMode: AnalysisMode = AnalysisMode.ONLINE_CLOUD,
)
