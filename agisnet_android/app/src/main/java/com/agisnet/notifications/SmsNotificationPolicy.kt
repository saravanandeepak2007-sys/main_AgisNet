package com.agisnet.notifications

import com.agisnet.data.analysis.AnalysisStatus
import com.agisnet.data.analysis.MessageCategory

object SmsNotificationPolicy {
    fun shouldNotify(
        status: AnalysisStatus,
        category: MessageCategory,
        notificationsAllowed: Boolean,
    ): Boolean = notificationsAllowed &&
        status == AnalysisStatus.COMPLETED &&
        category in setOf(MessageCategory.SUSPICIOUS, MessageCategory.THREAT)
}
