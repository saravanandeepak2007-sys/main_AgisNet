package com.agisnet.data.local

import android.content.Context
import androidx.room.Database
import androidx.room.migration.Migration
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.TypeConverters
import androidx.sqlite.db.SupportSQLiteDatabase
import com.agisnet.data.qr.intel.QrThreatDatabaseMetadataEntity
import com.agisnet.data.qr.intel.QrThreatIndicatorEntity

@Database(
    entities = [AnalyzedMessageEntity::class, QrScanEntity::class, QrThreatIndicatorEntity::class, QrThreatDatabaseMetadataEntity::class],
    version = 6,
    exportSchema = true,
)
@TypeConverters(Converters::class)
abstract class AgisNetDatabase : RoomDatabase() {
    abstract fun analyzedMessageDao(): AnalyzedMessageDao
    abstract fun qrScanHistoryDao(): QrScanHistoryDao
    abstract fun qrThreatDatabaseDao(): com.agisnet.data.qr.intel.QrThreatDatabaseDao

    companion object {
        fun create(context: Context): AgisNetDatabase =
            Room.databaseBuilder(context, AgisNetDatabase::class.java, "agisnet.db")
                .addMigrations(MIGRATION_1_2, MIGRATION_2_3, MIGRATION_3_4, MIGRATION_4_5, MIGRATION_5_6)
                .build()

        internal val MIGRATION_1_2 = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    """
                    UPDATE analyzed_messages
                    SET dedupeKey = dedupeKey || '-' || id
                    WHERE rowid NOT IN (
                        SELECT MIN(rowid) FROM analyzed_messages GROUP BY dedupeKey
                    )
                    """.trimIndent(),
                )
                db.execSQL(
                    "CREATE UNIQUE INDEX IF NOT EXISTS index_analyzed_messages_dedupeKey " +
                        "ON analyzed_messages (dedupeKey)",
                )
            }
        }

        internal val MIGRATION_2_3 = object : Migration(2, 3) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    "ALTER TABLE analyzed_messages ADD COLUMN analysisMode TEXT NOT NULL DEFAULT 'ONLINE_CLOUD'"
                )
            }
        }

        internal val MIGRATION_3_4 = object : Migration(3, 4) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS qr_scan_history (
                        id TEXT NOT NULL PRIMARY KEY,
                        payloadKind TEXT NOT NULL,
                        category TEXT NOT NULL,
                        summary TEXT NOT NULL,
                        evidenceCodes TEXT NOT NULL,
                        scannedAtMillis INTEGER NOT NULL
                    )
                    """.trimIndent(),
                )
            }
        }

        internal val MIGRATION_4_5 = object : Migration(4, 5) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE qr_scan_history ADD COLUMN riskScore INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE qr_scan_history ADD COLUMN confidence TEXT NOT NULL DEFAULT 'LIMITED'")
                db.execSQL("ALTER TABLE qr_scan_history ADD COLUMN verificationStatus TEXT NOT NULL DEFAULT 'INSUFFICIENT_INFORMATION'")
                db.execSQL("ALTER TABLE qr_scan_history ADD COLUMN analysisMode TEXT NOT NULL DEFAULT 'LOCAL_RULES'")
                db.execSQL("ALTER TABLE qr_scan_history ADD COLUMN threatSource TEXT")
                db.execSQL("ALTER TABLE qr_scan_history ADD COLUMN threatDatabaseUpdatedAtMillis INTEGER")
            }
        }

        internal val MIGRATION_5_6 = object : Migration(5, 6) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    "CREATE TABLE IF NOT EXISTS qr_threat_indicators (canonicalUrlSha256 TEXT NOT NULL, PRIMARY KEY(canonicalUrlSha256))",
                )
                db.execSQL(
                    "CREATE TABLE IF NOT EXISTS qr_threat_database_metadata (singletonId INTEGER NOT NULL, databaseVersion INTEGER NOT NULL, sourceId TEXT NOT NULL, generatedAtMillis INTEGER NOT NULL, expiresAtMillis INTEGER NOT NULL, installedAtMillis INTEGER NOT NULL, PRIMARY KEY(singletonId))",
                )
            }
        }
    }
}
