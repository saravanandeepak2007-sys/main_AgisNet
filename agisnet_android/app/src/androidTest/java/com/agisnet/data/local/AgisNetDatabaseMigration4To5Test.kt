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
class AgisNetDatabaseMigration4To5Test {
    private val databaseName = "agisnet-migration-v4-to-v5-test.db"

    @get:Rule
    val helper = MigrationTestHelper(
        InstrumentationRegistry.getInstrumentation(),
        AgisNetDatabase::class.java,
        emptyList(),
        FrameworkSQLiteOpenHelperFactory(),
    )

    @Test
    fun migrationPreservesQrHistoryAndAddsOnlyResultMetadata() {
        helper.createDatabase(databaseName, 4).apply {
            execSQL(
                """INSERT INTO qr_scan_history (id, payloadKind, category, summary, evidenceCodes, scannedAtMillis)
                   VALUES ('synthetic-qr', 'WEBSITE', 'UNKNOWN', 'Synthetic offline result', 'no_tls', 1710000000000)""".trimIndent(),
            )
            close()
        }

        val migrated = helper.runMigrationsAndValidate(databaseName, 5, true, AgisNetDatabase.MIGRATION_4_5)
        migrated.query(
            "SELECT id, summary, riskScore, confidence, verificationStatus, analysisMode, threatSource, threatDatabaseUpdatedAtMillis FROM qr_scan_history",
        ).use { cursor ->
            assertTrue(cursor.moveToFirst())
            assertEquals("synthetic-qr", cursor.getString(0))
            assertEquals("Synthetic offline result", cursor.getString(1))
            assertEquals(0, cursor.getInt(2))
            assertEquals("LIMITED", cursor.getString(3))
            assertEquals("INSUFFICIENT_INFORMATION", cursor.getString(4))
            assertEquals("LOCAL_RULES", cursor.getString(5))
            assertTrue(cursor.isNull(6))
            assertTrue(cursor.isNull(7))
        }
        migrated.close()
    }
}
