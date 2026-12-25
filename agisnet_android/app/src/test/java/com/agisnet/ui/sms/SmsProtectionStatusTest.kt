package com.agisnet.ui.sms

import org.junit.Assert.assertEquals
import org.junit.Test

class SmsProtectionStatusTest {
    @Test
    fun grantingPermissionAfterEnablingTheSwitchActivatesProtection() {
        assertEquals(
            SmsPermissionAction.ENABLE_PROTECTION,
            SmsProtectionPermissionPolicy.actionAfterRequest(
                permissionGranted = true,
                enableRequested = true,
                currentlyEnabled = false,
            ),
        )
    }

    @Test
    fun grantingPermissionFromThePermissionRowDoesNotEnableProtection() {
        assertEquals(
            SmsPermissionAction.NO_CHANGE,
            SmsProtectionPermissionPolicy.actionAfterRequest(
                permissionGranted = true,
                enableRequested = false,
                currentlyEnabled = false,
            ),
        )
    }

    @Test
    fun denyingPermissionWhileProtectionWasEnabledDisablesIt() {
        assertEquals(
            SmsPermissionAction.DISABLE_PROTECTION,
            SmsProtectionPermissionPolicy.actionAfterRequest(
                permissionGranted = false,
                enableRequested = false,
                currentlyEnabled = true,
            ),
        )
    }

    @Test
    fun protectionRemainsOffUntilExplicitlyEnabled() {
        val status = SmsProtectionStatusResolver.resolve(
            enabled = false,
            permissions = SmsPermissionSnapshot(
                smsGranted = true,
                notificationGranted = true,
                notificationsRequired = true,
            ),
            backendConfigured = true,
            tokenConfigured = true,
        )

        assertEquals(SmsProtectionStatus.OFF, status)
    }

    @Test
    fun missingSmsPermissionMeansProtectionIsUnavailable() {
        val status = SmsProtectionStatusResolver.resolve(
            enabled = true,
            permissions = SmsPermissionSnapshot(
                smsGranted = false,
                notificationGranted = true,
                notificationsRequired = true,
            ),
            backendConfigured = true,
            tokenConfigured = true,
        )

        assertEquals(SmsProtectionStatus.PERMISSION_REQUIRED, status)
    }

    @Test
    fun missingNotificationPermissionReportsLimitedAlertsWithoutClaimingOff() {
        val status = SmsProtectionStatusResolver.resolve(
            enabled = true,
            permissions = SmsPermissionSnapshot(
                smsGranted = true,
                notificationGranted = false,
                notificationsRequired = true,
            ),
            backendConfigured = true,
            tokenConfigured = true,
        )

        assertEquals(SmsProtectionStatus.NOTIFICATIONS_REQUIRED, status)
    }

    @Test
    fun missingBackendOrTokenPreventsActiveProtectionStatus() {
        val permissions = SmsPermissionSnapshot(
            smsGranted = true,
            notificationGranted = true,
            notificationsRequired = true,
        )

        assertEquals(
            SmsProtectionStatus.BACKEND_REQUIRED,
            SmsProtectionStatusResolver.resolve(true, permissions, false, true),
        )
        assertEquals(
            SmsProtectionStatus.TOKEN_REQUIRED,
            SmsProtectionStatusResolver.resolve(true, permissions, true, false),
        )
    }

    @Test
    fun confirmedOfflineAllowsLocalProtectionWithoutBackendConfig() {
        val status = SmsProtectionStatusResolver.resolve(
            enabled = true,
            permissions = SmsPermissionSnapshot(
                smsGranted = true,
                notificationGranted = true,
                notificationsRequired = true,
            ),
            backendConfigured = false,
            tokenConfigured = false,
            isOnline = false,
        )

        assertEquals(SmsProtectionStatus.ACTIVE_LOCAL_OFFLINE, status)
    }

    @Test
    fun unknownConnectivityDoesNotClaimLocalOfflineProtection() {
        val status = SmsProtectionStatusResolver.resolve(
            enabled = true,
            permissions = SmsPermissionSnapshot(
                smsGranted = true,
                notificationGranted = true,
                notificationsRequired = true,
            ),
            backendConfigured = false,
            tokenConfigured = false,
            isOnline = null,
        )

        assertEquals(SmsProtectionStatus.BACKEND_REQUIRED, status)
    }

    @Test
    fun onlineWithConfigIsCloudActive() {
        val status = SmsProtectionStatusResolver.resolve(
            enabled = true,
            permissions = SmsPermissionSnapshot(
                smsGranted = true,
                notificationGranted = true,
                notificationsRequired = true,
            ),
            backendConfigured = true,
            tokenConfigured = true,
            isOnline = true,
        )

        assertEquals(SmsProtectionStatus.ACTIVE, status)
    }
}
