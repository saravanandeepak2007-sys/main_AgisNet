package com.agisnet.ui.sms

import android.Manifest
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.agisnet.ui.components.AgisButton
import com.agisnet.ui.components.AgisButtonVariant
import com.agisnet.ui.components.GlowCard
import com.agisnet.ui.components.GlowTone
import com.agisnet.ui.components.SectionTitle
import com.agisnet.ui.components.StatusPill

@Composable
fun SmsProtectionScreen(
    viewModel: SmsProtectionViewModel,
    onOpenSettings: () -> Unit,
    onBack: () -> Unit,
) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    val lifecycleOwner = LocalLifecycleOwner.current
    var enableProtectionAfterPermission by remember { mutableStateOf(false) }
    var requestPermissionAfterConsent by remember { mutableStateOf(false) }

    val smsPermissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted ->
        viewModel.refreshPermissions()
        val action = SmsProtectionPermissionPolicy.actionAfterRequest(
            permissionGranted = granted,
            enableRequested = enableProtectionAfterPermission,
            currentlyEnabled = state.enabled,
        )
        enableProtectionAfterPermission = false
        when (action) {
            SmsPermissionAction.ENABLE_PROTECTION -> viewModel.setEnabled(true)
            SmsPermissionAction.DISABLE_PROTECTION -> viewModel.setEnabled(false)
            SmsPermissionAction.NO_CHANGE -> Unit
        }
    }
    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { viewModel.refreshPermissions() }

    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) viewModel.refreshPermissions()
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    fun startEnableFlow() {
        if (!state.consentAccepted) {
            requestPermissionAfterConsent = true
            viewModel.showConsentDialog()
            return
        }
        if (!state.smsPermissionGranted) {
            enableProtectionAfterPermission = true
            smsPermissionLauncher.launch(Manifest.permission.RECEIVE_SMS)
            return
        }
        viewModel.setEnabled(true)
    }

    if (state.showConsentDialog) {
        AlertDialog(
            onDismissRequest = {
                requestPermissionAfterConsent = false
                viewModel.dismissConsentDialog()
            },
            title = { Text("Enable Automatic SMS Protection?") },
            text = {
                Text(
                    "If you continue, AgisNet will receive new SMS messages on this device, store message content and sender locally for review, " +
                        "and send only message text to your configured AgisNet backend for analysis. " +
                        "AgisNet does not read existing SMS inbox messages, does not send sender to the backend, and does not block/delete/forward/reply to messages. " +
                        "You can turn this off at any time."
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    viewModel.acceptConsent()
                    if (requestPermissionAfterConsent) {
                        requestPermissionAfterConsent = false
                        if (state.smsPermissionGranted) {
                            viewModel.setEnabled(true)
                        } else {
                            enableProtectionAfterPermission = true
                            smsPermissionLauncher.launch(Manifest.permission.RECEIVE_SMS)
                        }
                    }
                }) { Text("I agree") }
            },
            dismissButton = {
                TextButton(onClick = {
                    requestPermissionAfterConsent = false
                    viewModel.dismissConsentDialog()
                }) { Text("Cancel") }
            },
        )
    }

    val tone = when (state.status) {
        SmsProtectionStatus.ACTIVE, SmsProtectionStatus.ACTIVE_LOCAL_OFFLINE -> GlowTone.SAFE
        SmsProtectionStatus.OFF -> GlowTone.WARNING
        else -> GlowTone.WARNING
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        item {
            Text("SMS protection", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
            Spacer(Modifier.height(4.dp))
            Text("Automatic protection for new incoming SMS messages. No existing inbox messages are read.", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }

        item {
            GlowCard(tone = tone) {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Automatic SMS Protection", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
                        Spacer(Modifier.height(4.dp))
                        StatusPill(statusTitle(state.status), tone)
                    }
                    Switch(
                        checked = state.enabled,
                        onCheckedChange = { enabled -> if (enabled) startEnableFlow() else viewModel.setEnabled(false) },
                    )
                }
                Spacer(Modifier.height(10.dp))
                Text(SmsProtectionStatusResolver.message(state.status), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                if (!state.backendConfigured || !state.tokenConfigured) {
                    Spacer(Modifier.height(10.dp))
                    AgisButton(onClick = onOpenSettings, variant = AgisButtonVariant.SECONDARY) { Text("Open connection settings") }
                }
            }
        }

        item {
            GlowCard(tone = GlowTone.NEUTRAL) {
                SectionTitle("Permissions", subtitle = "AgisNet requests only what is needed for new-SMS protection.")
                Spacer(Modifier.height(10.dp))
                PermissionRow(
                    title = "Receive SMS",
                    granted = state.smsPermissionGranted,
                    buttonLabel = "Grant SMS access",
                    onRequest = {
                        if (!state.consentAccepted) {
                            requestPermissionAfterConsent = true
                            viewModel.showConsentDialog()
                        } else {
                            enableProtectionAfterPermission = false
                            smsPermissionLauncher.launch(Manifest.permission.RECEIVE_SMS)
                        }
                    },
                )
                Spacer(Modifier.height(8.dp))
                if (state.notificationsRequired) {
                    PermissionRow(
                        title = "Show alerts",
                        granted = state.notificationPermissionGranted,
                        buttonLabel = "Grant notifications",
                        onRequest = { notificationPermissionLauncher.launch("android.permission.POST_NOTIFICATIONS") },
                    )
                } else {
                    Text("Notification permission is already available on this Android version.", style = MaterialTheme.typography.bodyMedium)
                }
                Spacer(Modifier.height(8.dp))
                Text("AgisNet does not request READ_SMS. It only receives new SMS broadcasts after you grant RECEIVE_SMS.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }

        item {
            GlowCard(tone = GlowTone.NEUTRAL) {
                SectionTitle("What automatic protection does")
                Spacer(Modifier.height(8.dp))
                Text("Receives new SMS broadcasts and saves them locally for review.")
                Text("When online and configured, sends only the message text to the configured AgisNet backend for analysis.")
                Text("When confirmed offline, analyzes the SMS locally on this device using local rules only (no backend/cloud reputation check).")
                Text("Keeps the sender on this device; the sender is never sent to the backend.")
                Text("Shows alerts for suspicious or high-risk results when notifications are allowed.")
                Spacer(Modifier.height(10.dp))
                HorizontalDivider()
                Spacer(Modifier.height(10.dp))
                Text("What it does not do", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                Spacer(Modifier.height(4.dp))
                Text("It does not block, delete, forward, or reply to messages.")
                Text("It does not create a safety verdict when analysis fails or is unavailable.")
                Text("It does not analyze messages automatically while the setting is OFF or permission is missing.")
                Text("It does not upload message content automatically when internet returns.")
            }
        }

        item {
            GlowCard(tone = GlowTone.NEUTRAL) {
                SectionTitle("Connection / mode")
                Spacer(Modifier.height(8.dp))
                Text(
                    when {
                        !state.connectivityKnown -> "Connectivity: checking. (unknown connectivity will not be treated as offline)"
                        state.isOnline -> "Connectivity: online (cloud analysis available when configured)"
                        else -> "Connectivity: offline (local rules will be used for eligible SMS)"
                    },
                    style = MaterialTheme.typography.bodyMedium,
                )
                Text(if (state.backendConfigured) "Backend URL: configured" else "Backend URL: not configured", style = MaterialTheme.typography.bodyMedium)
                Text(if (state.tokenConfigured) "Install token: configured" else "Install token: not configured", style = MaterialTheme.typography.bodyMedium)
                if (!state.backendConfigured || !state.tokenConfigured) {
                    Spacer(Modifier.height(6.dp))
                    Text("Cloud analysis requires backend URL and token. Confirmed-offline local analysis can still run when protection is enabled and SMS permission is granted.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                Spacer(Modifier.height(10.dp))
                AgisButton(onClick = onOpenSettings, variant = AgisButtonVariant.SECONDARY, modifier = Modifier.fillMaxWidth()) { Text("Connection settings") }
            }
        }

        item {
            Text(
                "Automatic analysis runs in the background through WorkManager. Real SMS behavior must be verified on your physical device; build and unit tests alone cannot prove delivery or OEM battery behavior.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun PermissionRow(
    title: String,
    granted: Boolean,
    buttonLabel: String,
    onRequest: () -> Unit,
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.Medium)
            Text(if (granted) "Granted" else "Not granted", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Spacer(Modifier.padding(horizontal = 6.dp))
        AgisButton(onClick = onRequest, enabled = !granted, variant = if (granted) AgisButtonVariant.GHOST else AgisButtonVariant.SECONDARY) {
            Text(if (granted) "Granted" else buttonLabel)
        }
    }
}

private fun statusTitle(status: SmsProtectionStatus): String = when (status) {
    SmsProtectionStatus.OFF -> "Off"
    SmsProtectionStatus.PERMISSION_REQUIRED -> "Permission required"
    SmsProtectionStatus.BACKEND_REQUIRED -> "Backend setup required (cloud)"
    SmsProtectionStatus.TOKEN_REQUIRED -> "Token required (cloud)"
    SmsProtectionStatus.NOTIFICATIONS_REQUIRED -> "On - alerts limited"
    SmsProtectionStatus.ACTIVE -> "Active (cloud)"
    SmsProtectionStatus.ACTIVE_LOCAL_OFFLINE -> "Active (local offline)"
}
