package com.agisnet.notifications

import com.agisnet.data.analysis.AnalysisStatus
import com.agisnet.data.analysis.MessageCategory
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SmsNotificationPolicyTest {
    @Test
    fun alertsOnlyForCompletedSuspiciousOrThreatMessagesWithPermission() {
        assertTrue(
            SmsNotificationPolicy.shouldNotify(
                AnalysisStatus.COMPLETED,
                MessageCategory.SUSPICIOUS,
                notificationsAllowed = true,
            ),
        )
        assertTrue(
            SmsNotificationPolicy.shouldNotify(
                AnalysisStatus.COMPLETED,
                MessageCategory.THREAT,
                notificationsAllowed = true,
            ),
        )
    }

    @Test
    fun doesNotAlertForNormalUnknownPendingFailedOrDeniedNotifications() {
        assertFalse(
            SmsNotificationPolicy.shouldNotify(
                AnalysisStatus.COMPLETED,
                MessageCategory.NORMAL,
                notificationsAllowed = true,
            ),
        )
        assertFalse(
            SmsNotificationPolicy.shouldNotify(
                AnalysisStatus.COMPLETED,
                MessageCategory.UNKNOWN,
                notificationsAllowed = true,
            ),
        )
        assertFalse(
            SmsNotificationPolicy.shouldNotify(
                AnalysisStatus.FAILED,
                MessageCategory.THREAT,
                notificationsAllowed = true,
            ),
        )
        assertFalse(
            SmsNotificationPolicy.shouldNotify(
                AnalysisStatus.PENDING,
                MessageCategory.THREAT,
                notificationsAllowed = true,
            ),
        )
        assertFalse(
            SmsNotificationPolicy.shouldNotify(
                AnalysisStatus.COMPLETED,
                MessageCategory.THREAT,
                notificationsAllowed = false,
            ),
        )
    }
}
