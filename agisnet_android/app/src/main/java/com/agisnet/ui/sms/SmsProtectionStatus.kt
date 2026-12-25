package com.agisnet.ui.sms

enum class SmsProtectionStatus {
    OFF,
    PERMISSION_REQUIRED,
    BACKEND_REQUIRED,
    TOKEN_REQUIRED,
    NOTIFICATIONS_REQUIRED,
    ACTIVE,
    ACTIVE_LOCAL_OFFLINE,
}

data class SmsPermissionSnapshot(
    val smsGranted: Boolean,
    val notificationGranted: Boolean,
    val notificationsRequired: Boolean,
)

enum class SmsPermissionAction {
    ENABLE_PROTECTION,
    DISABLE_PROTECTION,
    NO_CHANGE,
}

object SmsProtectionPermissionPolicy {
    fun actionAfterRequest(
        permissionGranted: Boolean,
        enableRequested: Boolean,
        currentlyEnabled: Boolean,
    ): SmsPermissionAction = when {
        permissionGranted && enableRequested -> SmsPermissionAction.ENABLE_PROTECTION
        !permissionGranted && currentlyEnabled -> SmsPermissionAction.DISABLE_PROTECTION
        else -> SmsPermissionAction.NO_CHANGE
    }
}

object SmsProtectionStatusResolver {
    fun resolve(
        enabled: Boolean,
        permissions: SmsPermissionSnapshot,
        backendConfigured: Boolean,
        tokenConfigured: Boolean,
        isOnline: Boolean? = null,
    ): SmsProtectionStatus {
        val cloudReady = backendConfigured && tokenConfigured
        val confirmedOffline = isOnline == false
        return when {
            !enabled -> SmsProtectionStatus.OFF
            !permissions.smsGranted -> SmsProtectionStatus.PERMISSION_REQUIRED
            permissions.notificationsRequired && !permissions.notificationGranted && (cloudReady || confirmedOffline) ->
                SmsProtectionStatus.NOTIFICATIONS_REQUIRED
            cloudReady -> SmsProtectionStatus.ACTIVE
            confirmedOffline -> SmsProtectionStatus.ACTIVE_LOCAL_OFFLINE
            !backendConfigured -> SmsProtectionStatus.BACKEND_REQUIRED
            !tokenConfigured -> SmsProtectionStatus.TOKEN_REQUIRED
            permissions.notificationsRequired && !permissions.notificationGranted ->
                SmsProtectionStatus.NOTIFICATIONS_REQUIRED
            else -> SmsProtectionStatus.ACTIVE
        }
    }

    fun message(status: SmsProtectionStatus): String = when (status) {
        SmsProtectionStatus.OFF -> "Automatic SMS Protection is off. No incoming SMS is analyzed automatically."
        SmsProtectionStatus.PERMISSION_REQUIRED ->
            "SMS permission is not granted. Automatic protection is unavailable until RECEIVE_SMS is granted."
        SmsProtectionStatus.BACKEND_REQUIRED ->
            "Configure a valid AgisNet backend URL for cloud analysis. If the device is confirmed offline, local SMS analysis can still run when enabled."
        SmsProtectionStatus.TOKEN_REQUIRED ->
            "Configure an operator-issued install token for cloud analysis. If the device is confirmed offline, local SMS analysis can still run when enabled."
        SmsProtectionStatus.NOTIFICATIONS_REQUIRED ->
            "Notification permission is not granted. Analysis can run, but suspicious and threat alerts cannot be shown."
        SmsProtectionStatus.ACTIVE ->
            "Automatic SMS Protection is active. New SMS messages can be analyzed by the configured cloud backend and are stored on this device."
        SmsProtectionStatus.ACTIVE_LOCAL_OFFLINE ->
            "Automatic SMS Protection is active in local-only offline mode. New SMS messages will be analyzed locally on this device (no backend/cloud reputation checks). Results are not a guarantee of safety."
    }
}
