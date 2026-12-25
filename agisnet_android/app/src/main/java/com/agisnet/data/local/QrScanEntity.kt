package com.agisnet.data.local

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "qr_scan_history")
data class QrScanEntity(
    @PrimaryKey val id: String,
    val payloadKind: String,
    val category: String,
    val summary: String,
    val evidenceCodes: String,
    val scannedAtMillis: Long,
    val riskScore: Int = 0,
    val confidence: String = "LIMITED",
    val verificationStatus: String = "INSUFFICIENT_INFORMATION",
    val analysisMode: String = "LOCAL_RULES",
    val threatSource: String? = null,
    val threatDatabaseUpdatedAtMillis: Long? = null,
)
