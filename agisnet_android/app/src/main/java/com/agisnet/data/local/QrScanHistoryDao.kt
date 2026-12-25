package com.agisnet.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface QrScanHistoryDao {
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(record: QrScanEntity)

    @Query("SELECT * FROM qr_scan_history ORDER BY scannedAtMillis DESC LIMIT 50")
    fun observeRecent(): Flow<List<QrScanEntity>>

    @Query("DELETE FROM qr_scan_history")
    suspend fun clearAll()
}
