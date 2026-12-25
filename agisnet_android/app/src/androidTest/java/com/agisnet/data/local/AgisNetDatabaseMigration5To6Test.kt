package com.agisnet.data.local

import androidx.room.testing.MigrationTestHelper
import androidx.sqlite.db.framework.FrameworkSQLiteOpenHelperFactory
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class AgisNetDatabaseMigration5To6Test {
    private val databaseName = "agisnet-migration-v5-to-v6-test.db"

    @get:Rule
    val helper = MigrationTestHelper(
        InstrumentationRegistry.getInstrumentation(),
        AgisNetDatabase::class.java,
        emptyList(),
        FrameworkSQLiteOpenHelperFactory(),
    )

    @Test
    fun migrationPreservesHistoryAndCreatesEmptyThreatDatabase() {
        helper.createDatabase(databaseName, 5).apply {
            execSQL(
                """INSERT INTO qr_scan_history (id, payloadKind, category, summary, evidenceCodes, scannedAtMillis,
                   riskScore, confidence, verificationStatus, analysisMode, threatSource, threatDatabaseUpdatedAtMillis)
                   VALUES ('history-v5', 'WEBSITE', 'UNKNOWN', 'Existing synthetic result', '', 1710000000000,
                   0, 'LIMITED', 'NO_KNOWN_MATCH', 'LOCAL_RULES', NULL, NULL)""".trimIndent(),
            )
            close()
        }

        val migrated = helper.runMigrationsAndValidate(databaseName, 6, true, AgisNetDatabase.MIGRATION_5_6)
        migrated.query("PRAGMA integrity_check").use { cursor ->
            assertTrue(cursor.moveToFirst())
            assertEquals("ok", cursor.getString(0))
        }
        migrated.query("SELECT id, summary, verificationStatus FROM qr_scan_history").use { cursor ->
            assertTrue(cursor.moveToFirst())
            assertEquals("history-v5", cursor.getString(0))
            assertEquals("Existing synthetic result", cursor.getString(1))
            assertEquals("NO_KNOWN_MATCH", cursor.getString(2))
        }
        migrated.query("SELECT COUNT(*) FROM qr_threat_indicators").use { cursor ->
            assertTrue(cursor.moveToFirst())
            assertEquals(0, cursor.getInt(0))
        }
        migrated.close()
    }
}
