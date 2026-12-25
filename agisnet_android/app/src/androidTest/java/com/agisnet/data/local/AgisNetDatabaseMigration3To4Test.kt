package com.agisnet.data.local

import androidx.room.Room
import androidx.room.testing.MigrationTestHelper
import androidx.sqlite.db.framework.FrameworkSQLiteOpenHelperFactory
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.flow.first
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class AgisNetDatabaseMigration3To4Test {
    private val testDbName = "agisnet-migration-v3-to-v4-test.db"

    @get:Rule
    val helper = MigrationTestHelper(
        InstrumentationRegistry.getInstrumentation(),
        AgisNetDatabase::class.java,
        emptyList(),
        FrameworkSQLiteOpenHelperFactory(),
    )

    @Test
    fun migrate3To4_preservesExistingAnalysisRowsAndCreatesQrHistoryTable() {
        helper.createDatabase(testDbName, 3).apply {
            execSQL(
                """
                INSERT INTO analyzed_messages (
                    id, source, sender, messageText, receivedAtMillis, analyzedAtMillis,
                    status, category, riskScore, confidence, riskLevel, summary, errorKind,
                    dedupeKey, analysisMode
                ) VALUES (
                    'existing-row', 'MANUAL', NULL, 'synthetic existing message',
                    1710000000000, 1710000001000, 'COMPLETED', 'NORMAL', 5, 0.91,
                    'Low', 'Existing result', NULL, 'manual-existing-dedupe', 'ONLINE_CLOUD'
                )
                """.trimIndent(),
            )
            close()
        }

        val migrated = helper.runMigrationsAndValidate(
            testDbName,
            4,
            true,
            AgisNetDatabase.MIGRATION_3_4,
        )

        migrated.query("SELECT COUNT(*) FROM analyzed_messages").use { cursor ->
            assertTrue(cursor.moveToFirst())
            assertEquals(1, cursor.getInt(0))
        }
        migrated.query("SELECT messageText, status, category, analysisMode FROM analyzed_messages").use { cursor ->
            assertTrue(cursor.moveToFirst())
            assertEquals("synthetic existing message", cursor.getString(0))
            assertEquals("COMPLETED", cursor.getString(1))
            assertEquals("NORMAL", cursor.getString(2))
            assertEquals("ONLINE_CLOUD", cursor.getString(3))
        }
        migrated.query("PRAGMA table_info(qr_scan_history)").use { cursor ->
            val names = mutableSetOf<String>()
            while (cursor.moveToNext()) {
                names += cursor.getString(cursor.getColumnIndexOrThrow("name"))
            }
            assertEquals(
                setOf("id", "payloadKind", "category", "summary", "evidenceCodes", "scannedAtMillis"),
                names,
            )
        }

        migrated.close()

        val roomDb = Room.databaseBuilder(
            InstrumentationRegistry.getInstrumentation().targetContext,
            AgisNetDatabase::class.java,
            testDbName,
        )
            .addMigrations(
                AgisNetDatabase.MIGRATION_1_2,
                AgisNetDatabase.MIGRATION_2_3,
                AgisNetDatabase.MIGRATION_3_4,
                AgisNetDatabase.MIGRATION_4_5,
                AgisNetDatabase.MIGRATION_5_6,
            )
            .build()

        try {
            val existing = kotlinx.coroutines.runBlocking {
                roomDb.analyzedMessageDao().getById("existing-row")
            }
            assertEquals("synthetic existing message", existing?.messageText)

            kotlinx.coroutines.runBlocking {
                roomDb.qrScanHistoryDao().insert(
                    QrScanEntity(
                        id = "qr-test",
                        payloadKind = "WEBSITE",
                        category = "SAFE",
                        summary = "Synthetic local result",
                        evidenceCodes = "",
                        scannedAtMillis = 1710000002000,
                    ),
                )
            }
            val recent = kotlinx.coroutines.runBlocking {
                roomDb.qrScanHistoryDao().observeRecent().first()
            }
            assertEquals(1, recent.size)
            assertEquals("qr-test", recent.single().id)
        } finally {
            roomDb.close()
        }
    }
}
