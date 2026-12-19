package com.agisnet.data.local

import androidx.room.TypeConverter
import com.agisnet.data.analysis.AnalysisStatus
import com.agisnet.data.analysis.MessageCategory
import com.agisnet.data.analysis.MessageSource

class Converters {
    @TypeConverter fun fromSource(value: MessageSource): String = value.name
    @TypeConverter fun toSource(value: String): MessageSource = runCatching { MessageSource.valueOf(value) }.getOrDefault(MessageSource.MANUAL)
    @TypeConverter fun fromStatus(value: AnalysisStatus): String = value.name
    @TypeConverter fun toStatus(value: String): AnalysisStatus = runCatching { AnalysisStatus.valueOf(value) }.getOrDefault(AnalysisStatus.FAILED)
    @TypeConverter fun fromCategory(value: MessageCategory): String = value.name
    @TypeConverter fun toCategory(value: String): MessageCategory = runCatching { MessageCategory.valueOf(value) }.getOrDefault(MessageCategory.UNKNOWN)
}
