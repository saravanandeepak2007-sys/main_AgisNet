package com.agisnet.ui.sms

import android.Manifest
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.collectAsStateWithLifecycle

@OptIn(ExperimentalMaterial3Api::class)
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

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("SMS protection") },
                navigationIcon = { TextButton(onClick = onBack) { Text("Back") } },
            )
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(20.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text("Automatic SMS Protection", style = MaterialTheme.typography.titleLarge)
                        Switch(
                            checked = state.enabled,
                            onCheckedChange = { enabled ->
                                if (enabled) startEnableFlow() else viewModel.setEnabled(false)
                            },
                        )
                    }
                    Text(
                        text = statusTitle(state.status),
                        color = statusColor(state.status, MaterialTheme.colorScheme),
                        style = MaterialTheme.typography.titleMedium,
                    )
                    Text(
                        text = SmsProtectionStatusResolver.message(state.status),
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    if (!state.backendConfigured || !state.tokenConfigured) {
                        TextButton(onClick = onOpenSettings) { Text("Open connection settings") }
                    }
                }
            }

            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("Permissions", style = MaterialTheme.typography.titleLarge)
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
                    if (state.notificationsRequired) {
                        PermissionRow(
                            title = "Show alerts",
                            granted = state.notificationPermissionGranted,
                            buttonLabel = "Grant notification access",
                            onRequest = {
                                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                            },
                        )
                    } else {
                        Text("Notification permission is already available on this Android version.")
                    }
                    Text(
                        "AgisNet does not request READ_SMS. It only receives new SMS broadcasts after you grant RECEIVE_SMS.",
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }

            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("What automatic protection does", style = MaterialTheme.typography.titleLarge)
                    Text("Receives new SMS broadcasts and saves them locally for review.")
                    Text("Sends only the message text to the configured AgisNet backend for analysis.")
                    Text("Keeps the sender on this device; the sender is never sent to the backend.")
                    Text("Shows alerts for suspicious or high-risk results when notifications are allowed.")
                    HorizontalDivider()
                    Text("What it does not do", style = MaterialTheme.typography.titleMedium)
                    Text("It does not block, delete, forward, or reply to messages.")
                    Text("It does not create a safety verdict when analysis fails or is unavailable.")
                    Text("It does not analyze messages automatically while the setting is OFF or permission is missing.")
                }
            }

            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Connection", style = MaterialTheme.typography.titleLarge)
                    Text(
                        if (state.backendConfigured) "Backend URL: configured" else "Backend URL: not configured",
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    Text(
                        if (state.tokenConfigured) "Install token: configured" else "Install token: not configured",
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    OutlinedButton(onClick = onOpenSettings, modifier = Modifier.fillMaxWidth()) {
                        Text("Connection settings")
                    }
                }
            }

            Text(
                "Automatic analysis runs in the background through WorkManager. Real SMS behavior must be verified on your physical device; build and unit tests alone cannot prove delivery or OEM battery behavior.",
                style = MaterialTheme.typography.bodySmall,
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
        Text(
            text = "$title: ${if (granted) "granted" else "not granted"}",
            style = MaterialTheme.typography.bodyLarge,
        )
        Button(onClick = onRequest, enabled = !granted) { Text(buttonLabel) }
    }
}

private fun statusTitle(status: SmsProtectionStatus): String = when (status) {
    SmsProtectionStatus.OFF -> "Off"
    SmsProtectionStatus.PERMISSION_REQUIRED -> "Permission required"
    SmsProtectionStatus.BACKEND_REQUIRED -> "Backend setup required"
    SmsProtectionStatus.TOKEN_REQUIRED -> "Token required"
    SmsProtectionStatus.NOTIFICATIONS_REQUIRED -> "On - alerts limited"
    SmsProtectionStatus.ACTIVE -> "Active"
}

@Composable
private fun statusColor(status: SmsProtectionStatus, colors: androidx.compose.material3.ColorScheme) =
    when (status) {
        SmsProtectionStatus.ACTIVE -> colors.primary
        SmsProtectionStatus.OFF -> colors.onSurfaceVariant
        else -> colors.error
    }
