package com.agisnet.data.local

import android.content.Context
import androidx.room.Database
import androidx.room.migration.Migration
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.TypeConverters
import androidx.sqlite.db.SupportSQLiteDatabase

@Database(entities = [AnalyzedMessageEntity::class], version = 2, exportSchema = false)
@TypeConverters(Converters::class)
abstract class AgisNetDatabase : RoomDatabase() {
    abstract fun analyzedMessageDao(): AnalyzedMessageDao

    companion object {
        fun create(context: Context): AgisNetDatabase =
            Room.databaseBuilder(context, AgisNetDatabase::class.java, "agisnet.db")
                .addMigrations(MIGRATION_1_2)
                .build()

        private val MIGRATION_1_2 = object : Migration(1, 2) {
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
    }
}
