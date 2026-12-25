package com.agisnet.data.local

import android.database.sqlite.SQLiteConstraintException
import androidx.room.Room
import androidx.room.testing.MigrationTestHelper
import androidx.sqlite.db.framework.FrameworkSQLiteOpenHelperFactory
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class AgisNetDatabaseMigration2To3Test {
    private val testDbName = "agisnet-migration-v2-to-v3-test.db"

    @get:Rule
    val helper = MigrationTestHelper(
        InstrumentationRegistry.getInstrumentation(),
        AgisNetDatabase::class.java,
        emptyList(),
        FrameworkSQLiteOpenHelperFactory(),
    )

    @Test
    fun migrate2To3_preservesRowsAddsDefaultAnalysisModeAndKeepsDedupeIndex() {
        helper.createDatabase(testDbName, 2).apply {
            execSQL(
                """
                INSERT INTO analyzed_messages (
                    id, source, sender, messageText, receivedAtMillis, analyzedAtMillis,
                    status, category, riskScore, confidence, riskLevel, summary, errorKind, dedupeKey
                ) VALUES (
                    'msg-pending', 'MANUAL', NULL, 'encv1:pending-body', 1710000000000, NULL,
                    'PENDING', 'UNKNOWN', NULL, NULL, NULL, NULL, NULL, 'manual|pending-fp'
                )
                """.trimIndent(),
            )
            execSQL(
                """
                INSERT INTO analyzed_messages (
                    id, source, sender, messageText, receivedAtMillis, analyzedAtMillis,
                    status, category, riskScore, confidence, riskLevel, summary, errorKind, dedupeKey
                ) VALUES (
                    'msg-normal', 'MANUAL', 'encv1:+15550001111', 'encv1:hello there', 1710000001000, 1710000002000,
                    'COMPLETED', 'NORMAL', 5, 0.91, 'Low', 'Normal message', NULL, 'manual|normal-fp'
                )
                """.trimIndent(),
            )
            execSQL(
                """
                INSERT INTO analyzed_messages (
                    id, source, sender, messageText, receivedAtMillis, analyzedAtMillis,
                    status, category, riskScore, confidence, riskLevel, summary, errorKind, dedupeKey
                ) VALUES (
                    'msg-suspicious', 'SHARE', 'encv1:sender-x', 'encv1:verify account', 1710000003000, 1710000004000,
                    'COMPLETED', 'SUSPICIOUS', 82, 0.88, 'High', 'Suspicious indicators found', NULL, 'share|suspicious-fp'
                )
                """.trimIndent(),
            )
            execSQL(
                """
                INSERT INTO analyzed_messages (
                    id, source, sender, messageText, receivedAtMillis, analyzedAtMillis,
                    status, category, riskScore, confidence, riskLevel, summary, errorKind, dedupeKey
                ) VALUES (
                    'msg-failed', 'MANUAL', NULL, 'plain-synthetic-text', 1710000005000, 1710000006000,
                    'FAILED', 'UNKNOWN', NULL, NULL, NULL, NULL, 'API_ERROR', 'manual|failed-fp'
                )
                """.trimIndent(),
            )
            close()
        }

        val migrated = helper.runMigrationsAndValidate(testDbName, 3, true, AgisNetDatabase.MIGRATION_2_3)

        migrated.query("SELECT COUNT(*) FROM analyzed_messages").use { cursor ->
            assertTrue(cursor.moveToFirst())
            assertEquals(4, cursor.getInt(0))
        }

        migrated.query("PRAGMA table_info(analyzed_messages)").use { cursor ->
            var hasAnalysisMode = false
            var analysisModeNotNull = false
            var analysisModeDefault: String? = null
            while (cursor.moveToNext()) {
                if (cursor.getString(cursor.getColumnIndexOrThrow("name")) == "analysisMode") {
                    hasAnalysisMode = true
                    analysisModeNotNull = cursor.getInt(cursor.getColumnIndexOrThrow("notnull")) == 1
                    analysisModeDefault = cursor.getString(cursor.getColumnIndexOrThrow("dflt_value"))
                }
            }
            assertTrue(hasAnalysisMode)
            assertTrue(analysisModeNotNull)
            assertEquals("'ONLINE_CLOUD'", analysisModeDefault)
        }

        migrated.query("PRAGMA index_list('analyzed_messages')").use { cursor ->
            var foundDedupeIndex = false
            var dedupeIndexUnique = false
            while (cursor.moveToNext()) {
                if (cursor.getString(cursor.getColumnIndexOrThrow("name")) == "index_analyzed_messages_dedupeKey") {
                    foundDedupeIndex = true
                    dedupeIndexUnique = cursor.getInt(cursor.getColumnIndexOrThrow("unique")) == 1
                }
            }
            assertTrue(foundDedupeIndex)
            assertTrue(dedupeIndexUnique)
        }

        migrated.query("SELECT id, source, sender, messageText, status, category, analysisMode, dedupeKey, riskScore, errorKind FROM analyzed_messages ORDER BY id").use { cursor ->
            assertTrue(cursor.moveToFirst())

            assertEquals("msg-failed", cursor.getString(0))
            assertEquals("MANUAL", cursor.getString(1))
            assertTrue(cursor.isNull(2))
            assertEquals("plain-synthetic-text", cursor.getString(3))
            assertEquals("FAILED", cursor.getString(4))
            assertEquals("UNKNOWN", cursor.getString(5))
            assertEquals("ONLINE_CLOUD", cursor.getString(6))
            assertEquals("manual|failed-fp", cursor.getString(7))
            assertTrue(cursor.isNull(8))
            assertEquals("API_ERROR", cursor.getString(9))

            assertTrue(cursor.moveToNext())
            assertEquals("msg-normal", cursor.getString(0))
            assertEquals("MANUAL", cursor.getString(1))
            assertEquals("encv1:+15550001111", cursor.getString(2))
            assertEquals("encv1:hello there", cursor.getString(3))
            assertEquals("COMPLETED", cursor.getString(4))
            assertEquals("NORMAL", cursor.getString(5))
            assertEquals("ONLINE_CLOUD", cursor.getString(6))
            assertEquals("manual|normal-fp", cursor.getString(7))
            assertEquals(5, cursor.getInt(8))
            assertTrue(cursor.isNull(9))

            assertTrue(cursor.moveToNext())
            assertEquals("msg-pending", cursor.getString(0))
            assertTrue(cursor.isNull(2))
            assertEquals("PENDING", cursor.getString(4))
            assertEquals("UNKNOWN", cursor.getString(5))
            assertEquals("ONLINE_CLOUD", cursor.getString(6))

            assertTrue(cursor.moveToNext())
            assertEquals("msg-suspicious", cursor.getString(0))
            assertEquals("SHARE", cursor.getString(1))
            assertEquals("SUSPICIOUS", cursor.getString(5))
            assertEquals("ONLINE_CLOUD", cursor.getString(6))
            assertEquals(82, cursor.getInt(8))
            assertFalse(cursor.moveToNext())
        }
        try {
            migrated.execSQL(
                """
                INSERT INTO analyzed_messages (
                    id, source, sender, messageText, receivedAtMillis, analyzedAtMillis,
                    status, category, riskScore, confidence, riskLevel, summary, errorKind, dedupeKey,
                    analysisMode
                ) VALUES (
                    'msg-duplicate-dedupe', 'MANUAL', NULL, 'synthetic duplicate insert', 1710000007000, NULL,
                    'PENDING', 'UNKNOWN', NULL, NULL, NULL, NULL, NULL, 'manual|normal-fp', 'ONLINE_CLOUD'
                )
                """.trimIndent(),
            )
            fail("Duplicate dedupeKey insertion should be rejected by the unique index")
        } catch (expected: SQLiteConstraintException) {
            // Expected: unique index on dedupeKey rejects the synthetic duplicate row.
        }

        migrated.close()

        val roomDb = Room.databaseBuilder(
            InstrumentationRegistry.getInstrumentation().targetContext,
            AgisNetDatabase::class.java,
            testDbName,
        )
            .addMigrations(
                AgisNetDatabase.MIGRATION_1_2, AgisNetDatabase.MIGRATION_2_3,
                AgisNetDatabase.MIGRATION_3_4, AgisNetDatabase.MIGRATION_4_5,
                AgisNetDatabase.MIGRATION_5_6,
            )
            .build()

        try {
            val dao = roomDb.analyzedMessageDao()
            val pending = kotlinx.coroutines.runBlocking { dao.getById("msg-pending") }
            val normal = kotlinx.coroutines.runBlocking { dao.getById("msg-normal") }
            assertEquals(com.agisnet.data.offline.AnalysisMode.ONLINE_CLOUD, pending?.analysisMode)
            assertEquals("encv1:hello there", normal?.messageText)

            kotlinx.coroutines.runBlocking {
                dao.updateAnalysis(
                    id = "msg-normal",
                    status = com.agisnet.data.analysis.AnalysisStatus.COMPLETED,
                    category = com.agisnet.data.analysis.MessageCategory.SUSPICIOUS,
                    riskScore = 55,
                    confidence = 0.6,
                    riskLevel = "Medium",
                    summary = "Updated after migration",
                    errorKind = null,
                    analyzedAtMillis = 1710000009000L,
                    analysisMode = com.agisnet.data.offline.AnalysisMode.OFFLINE_LOCAL_RULES,
                )
            }

            val updated = kotlinx.coroutines.runBlocking { dao.getById("msg-normal") }
            assertEquals(com.agisnet.data.offline.AnalysisMode.OFFLINE_LOCAL_RULES, updated?.analysisMode)
            assertEquals("Updated after migration", updated?.summary)
        } finally {
            roomDb.close()
        }
    }
}
