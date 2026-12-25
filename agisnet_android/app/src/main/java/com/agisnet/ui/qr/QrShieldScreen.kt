package com.agisnet.ui.qr

import android.Manifest
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.core.net.toUri
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import com.agisnet.data.local.QrScanHistoryRepository
import com.agisnet.data.qr.QrPayloadKind
import com.agisnet.data.qr.QrSecurityCategory
import com.agisnet.data.qr.QrOfflineClassifier
import com.agisnet.data.qr.QrShieldResult
import com.agisnet.data.qr.QrResultState
import com.agisnet.ui.components.AgisButton
import com.agisnet.ui.components.AgisButtonVariant
import com.agisnet.ui.components.GlowCard
import com.agisnet.ui.components.GlowTone
import com.agisnet.ui.components.SectionTitle
import com.agisnet.ui.components.StatusPill
import com.google.mlkit.vision.barcode.BarcodeScanning
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.common.InputImage
import java.net.URLEncoder
import java.text.DateFormat
import java.util.Date
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.launch

@androidx.camera.core.ExperimentalGetImage
@Composable
fun QrShieldScreen(
    historyRepository: QrScanHistoryRepository,
    threatLookup: com.agisnet.data.qr.intel.QrThreatLookup? = null,
    onBack: () -> Unit,
) {
    val context = LocalContext.current
    var cameraEnabled by remember { mutableStateOf(false) }
    var result by remember { mutableStateOf<QrShieldResult?>(null) }
    var isAutoAnalysing by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf<String?>(null) }
    var payloadDialog by remember { mutableStateOf<String?>(null) }
    var confirmClearHistory by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    val history by historyRepository.observeRecent().collectAsState(initial = emptyList())
    val lifecycleOwner = LocalLifecycleOwner.current

    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_STOP) cameraEnabled = false
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    suspend fun record(result: QrShieldResult): Boolean = try {
        historyRepository.save(result, System.currentTimeMillis())
        true
    } catch (cancelled: kotlinx.coroutines.CancellationException) {
        throw cancelled
    } catch (_: Exception) {
        false
    }

    suspend fun analyzeDecoded(decoded: String) {
        isAutoAnalysing = true
        message = null
        try {
            val classified = QrOfflineClassifier(threatLookup).classify(decoded)
            result = classified
            if (!record(classified)) {
                message = "QR analysis completed, but its result could not be saved locally."
            }
        } catch (cancelled: kotlinx.coroutines.CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            result = null
            message = "QR analysis could not be completed on this device. No result was saved."
        } finally {
            isAutoAnalysing = false
        }
    }

    val cameraPermission = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted ->
        cameraEnabled = granted
        if (!granted) message = "Camera permission was denied. QR image selection and manual payload review remain available."
    }

    val imagePicker = rememberLauncherForActivityResult(
        ActivityResultContracts.PickVisualMedia(),
    ) { uri ->
        if (uri != null) {
            isAutoAnalysing = true
            decodeImage(context, uri) { decoded ->
                if (decoded == null) {
                    isAutoAnalysing = false
                    message = "No QR code was detected in the selected image."
                } else {
                    scope.launch { analyzeDecoded(decoded) }
                }
            }
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            Text("QR Shield", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
            Spacer(Modifier.height(4.dp))
            Text("Verify website and UPI QR codes locally before opening. Decoded links are never opened automatically.", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }

        item {
            GlowCard(tone = GlowTone.CYAN) {
                SectionTitle("Scan QR code", subtitle = "Use camera or gallery. Analysis runs locally on this device.")
                Spacer(Modifier.height(12.dp))
                Box(
                    modifier = Modifier.fillMaxWidth().height(220.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    if (cameraEnabled) {
                        CameraQrPreview(
                            onValue = { value ->
                                cameraEnabled = false
                                scope.launch { analyzeDecoded(value) }
                            },
                        )
                    } else {
                        Surface(shape = RoundedCornerShape(18.dp), color = Color.White.copy(alpha = 0.7f), border = androidx.compose.foundation.BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.5f))) {
                            Column(modifier = Modifier.fillMaxSize().padding(20.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center) {
                                Text("QR", style = MaterialTheme.typography.headlineLarge, color = MaterialTheme.colorScheme.primary, fontWeight = FontWeight.Bold)
                                Spacer(Modifier.height(8.dp))
                                Text("Point camera at a QR code or pick an image", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                    }
                }
                Spacer(Modifier.height(12.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                    AgisButton(onClick = { cameraPermission.launch(Manifest.permission.CAMERA) }, modifier = Modifier.weight(1f)) {
                        Text(if (cameraEnabled) "Restart camera" else "Scan camera")
                    }
                    AgisButton(onClick = { imagePicker.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly)) }, modifier = Modifier.weight(1f), variant = AgisButtonVariant.SECONDARY) {
                        Text("Choose image")
                    }
                }
                if (cameraEnabled) {
                    Spacer(Modifier.height(8.dp))
                    AgisButton(onClick = { cameraEnabled = false }, variant = AgisButtonVariant.GHOST, modifier = Modifier.fillMaxWidth()) { Text("Stop camera") }
                }
            }
        }

        if (isAutoAnalysing) {
            item {
                GlowCard(tone = GlowTone.CYAN) {
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.CenterVertically) {
                        CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
                        Text("Analyzing QR locally…", style = MaterialTheme.typography.bodyMedium)
                    }
                }
            }
        }
        message?.let { msg ->
            item { GlowCard(tone = GlowTone.WARNING) { Text(msg, color = MaterialTheme.colorScheme.error) } }
        }

        result?.let { r ->
            item {
                ResultCard(
                    result = r,
                    context = context,
                    onInspectPayload = { payloadDialog = displayablePayload(r.rawContent, r.payloadKind) },
                    onUpiUnavailable = { message = "No installed payment app can open this UPI request." },
                )
            }
        }

        item { SectionTitle("Recent local scan history", subtitle = "Stored on this device only.") }
        if (history.isEmpty()) {
            item { GlowCard(tone = GlowTone.NEUTRAL) { Text("No QR scans saved yet.", color = MaterialTheme.colorScheme.onSurfaceVariant) } }
        } else {
            items(history.take(10), key = { it.id }) { record ->
                val tone = historyTone(record.category)
                GlowCard(tone = tone, contentPadding = PaddingValues(14.dp)) {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.Top) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("${record.payloadKind} • ${record.category}", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                            Spacer(Modifier.height(4.dp))
                            Text(record.summary, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Text(DateFormat.getDateTimeInstance().format(Date(record.scannedAtMillis)), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        StatusPill(shortCategory(record.category), tone, dot = false)
                    }
                }
            }
            item {
                AgisButton(onClick = { confirmClearHistory = true }, variant = AgisButtonVariant.GHOST) { Text("Clear QR history") }
            }
        }
    }

    if (payloadDialog != null) {
        AlertDialog(
            onDismissRequest = { payloadDialog = null },
            title = { Text("Decoded QR payload") },
            text = { Text(payloadDialog.orEmpty(), style = MaterialTheme.typography.bodySmall) },
            confirmButton = { TextButton(onClick = { payloadDialog = null }) { Text("Done") } },
        )
    }

    if (confirmClearHistory) {
        AlertDialog(
            onDismissRequest = { confirmClearHistory = false },
            title = { Text("Clear QR history?") },
            text = { Text("This removes all saved QR scan summaries from this device. It cannot be undone.") },
            confirmButton = {
                TextButton(onClick = {
                    scope.launch {
                        try {
                            historyRepository.clearAll()
                        } catch (cancelled: kotlinx.coroutines.CancellationException) {
                            throw cancelled
                        } catch (_: Exception) {
                            message = "QR history could not be cleared."
                        }
                        confirmClearHistory = false
                    }
                }) { Text("Clear history") }
            },
            dismissButton = { TextButton(onClick = { confirmClearHistory = false }) { Text("Cancel") } },
        )
    }
}

@androidx.camera.core.ExperimentalGetImage
@Composable
private fun CameraQrPreview(onValue: (String) -> Unit) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    var previewError by remember { mutableStateOf<String?>(null) }
    val scanner = remember { BarcodeScanning.getClient() }
    val executor = remember { Executors.newSingleThreadExecutor() }
    val delivered = remember { AtomicBoolean(false) }
    val disposed = remember { AtomicBoolean(false) }
    val cameraProvider = remember { AtomicReference<ProcessCameraProvider?>(null) }
    val boundUseCases = remember { AtomicReference<List<androidx.camera.core.UseCase>>(emptyList()) }

    DisposableEffect(scanner, executor) {
        onDispose {
            disposed.set(true)
            cameraProvider.get()?.let { provider ->
                val useCases = boundUseCases.get()
                if (useCases.isNotEmpty()) provider.unbind(*useCases.toTypedArray())
            }
            scanner.close()
            executor.shutdownNow()
        }
    }

    Box(modifier = Modifier.fillMaxWidth().height(220.dp)) {
        AndroidView(
            modifier = Modifier.fillMaxSize(),
            factory = { viewContext ->
                PreviewView(viewContext).also { previewView ->
                    val providerFuture = ProcessCameraProvider.getInstance(viewContext)
                    providerFuture.addListener({
                        try {
                            if (disposed.get()) return@addListener
                            val provider = providerFuture.get()
                            val preview = Preview.Builder().build().also {
                                it.setSurfaceProvider(previewView.surfaceProvider)
                            }
                            val analysis = ImageAnalysis.Builder()
                                .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                                .build()
                                .also { imageAnalysis ->
                                    imageAnalysis.setAnalyzer(executor) { imageProxy ->
                                        val mediaImage = imageProxy.image
                                        if (mediaImage == null) {
                                            imageProxy.close()
                                            return@setAnalyzer
                                        }
                                        val image = InputImage.fromMediaImage(
                                            mediaImage,
                                            imageProxy.imageInfo.rotationDegrees,
                                        )
                                        scanner.process(image)
                                            .addOnSuccessListener { barcodes ->
                                                val value = barcodes
                                                    .asSequence()
                                                    .mapNotNull(Barcode::getRawValue)
                                                    .firstOrNull()
                                                if (value != null && delivered.compareAndSet(false, true)) {
                                                    onValue(value)
                                                }
                                            }
                                            .addOnCompleteListener { imageProxy.close() }
                                    }
                                }
                            if (disposed.get()) return@addListener
                            provider.bindToLifecycle(
                                lifecycleOwner,
                                CameraSelector.DEFAULT_BACK_CAMERA,
                                preview,
                                analysis,
                            )
                            cameraProvider.set(provider)
                            boundUseCases.set(listOf(preview, analysis))
                        } catch (_: Exception) {
                            previewError = "The camera preview could not be started."
                        }
                    }, ContextCompat.getMainExecutor(viewContext))
                }
            },
        )
        Surface(
            modifier = Modifier.align(Alignment.Center).size(150.dp),
            shape = RoundedCornerShape(16.dp),
            color = Color.Transparent,
            border = androidx.compose.foundation.BorderStroke(2.dp, Color.White.copy(alpha = 0.92f)),
        ) { }
        previewError?.let {
            Text(it, color = MaterialTheme.colorScheme.error, modifier = Modifier.align(Alignment.Center).padding(12.dp))
        }
    }
}

private fun decodeImage(context: Context, uri: Uri, onValue: (String?) -> Unit) {
    val scanner = BarcodeScanning.getClient()
    val image = runCatching { InputImage.fromFilePath(context, uri) }.getOrNull()
    if (image == null) {
        scanner.close()
        onValue(null)
        return
    }
    scanner.process(image)
        .addOnSuccessListener { barcodes -> onValue(barcodes.firstNotNullOfOrNull(Barcode::getRawValue)) }
        .addOnFailureListener { onValue(null) }
        .addOnCompleteListener { scanner.close() }
}

@Composable
private fun ResultCard(
    result: QrShieldResult,
    context: Context,
    onInspectPayload: () -> Unit,
    onUpiUnavailable: () -> Unit,
) {
    val tone = when (result.category) {
        QrSecurityCategory.MALICIOUS, QrSecurityCategory.HIGH_RISK -> GlowTone.DANGER
        QrSecurityCategory.SUSPICIOUS, QrSecurityCategory.UNVERIFIED, QrSecurityCategory.UNKNOWN -> GlowTone.WARNING
        else -> GlowTone.SAFE
    }
    val categoryLabel = when (result.category) {
        QrSecurityCategory.VERIFIED -> "UNKNOWN"
        QrSecurityCategory.NO_KNOWN_THREAT_DETECTED -> "NO KNOWN THREAT DETECTED"
        QrSecurityCategory.SAFE -> "NO KNOWN THREAT DETECTED"
        QrSecurityCategory.SUSPICIOUS -> "SUSPICIOUS"
        QrSecurityCategory.HIGH_RISK -> "HIGH RISK"
        QrSecurityCategory.MALICIOUS -> "MALICIOUS"
        QrSecurityCategory.UNVERIFIED -> "UNVERIFIED"
        QrSecurityCategory.UNKNOWN -> "UNKNOWN"
    }
    GlowCard(tone = tone) {
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
            Text("Scan result", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
            StatusPill(categoryLabel, tone, dot = false)
        }
        Spacer(Modifier.height(8.dp))
        Text("Risk score: ${result.riskScore}/100 • Confidence: ${result.confidence.name.lowercase().replace('_', ' ')}", style = MaterialTheme.typography.bodyMedium)
        Spacer(Modifier.height(6.dp))
        Text(result.resultState.displayLabel(), style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.primary)
        Text("Threat intelligence: ${result.threatIntelligenceState.displayLabel()}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text("Online verification: not performed", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        result.threatMatchType?.let { matchType ->
            Text(
                when (matchType) {
                    com.agisnet.data.qr.QrThreatMatchType.EXACT_URL -> "Match scope: exact normalized URL"
                    com.agisnet.data.qr.QrThreatMatchType.LEGACY_EXACT_URL -> "Match scope: exact URL (legacy snapshot)"
                    com.agisnet.data.qr.QrThreatMatchType.DOMAIN -> "Match scope: exact hostname domain"
                },
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Text(result.summary, style = MaterialTheme.typography.bodyLarge)
        Spacer(Modifier.height(8.dp))
        Text("Payload type: ${result.payloadKind.name.replace('_', ' ')} • Analysis: local rules", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text("Verification: ${result.verificationStatus.name.lowercase().replace('_', ' ')}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        result.threatSource?.let { source -> Text("Threat match source: $source", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
        result.threatDatabaseUpdatedAtMillis?.let { updatedAt -> Text("Threat data updated: ${DateFormat.getDateTimeInstance().format(Date(updatedAt))}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
        if (result.evidence.isNotEmpty()) {
            Spacer(Modifier.height(8.dp))
            result.evidence.forEach { evidence -> Text("${evidence.title}: ${evidence.detail}", style = MaterialTheme.typography.bodyMedium) }
        }
        Spacer(Modifier.height(8.dp))
        Text("A local no-match result does not prove a QR is safe. Offline checks cannot confirm current website reputation, ownership, certificate status, or whether a physical QR sticker was replaced.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.height(10.dp))
        AgisButton(onClick = onInspectPayload, variant = AgisButtonVariant.SECONDARY) { Text("Inspect payload") }
        result.upiPayload?.let { payment ->
            Spacer(Modifier.height(12.dp))
            HorizontalDividerLine()
            Spacer(Modifier.height(10.dp))
            Text("UPI payment request", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            Text("Payee VPA: ${payment.payeeVpa}")
            payment.payeeName?.let { Text("Displayed name: $it") }
            payment.amount?.let { Text("Amount: $it ${payment.currency ?: "INR"}") }
            payment.transactionNote?.let { Text("Note: $it") }
            Spacer(Modifier.height(10.dp))
            AgisButton(onClick = {
                if (!openUpiIntent(context, payment.payeeVpa, payment.payeeName, payment.amount, payment.currency, payment.transactionNote)) {
                    onUpiUnavailable()
                }
            }, variant = AgisButtonVariant.DANGER, modifier = Modifier.fillMaxWidth()) {
                Text("Continue to UPI app")
            }
            Spacer(Modifier.height(6.dp))
            Text("This opens an external payment app only after you press the button. AgisNet cannot verify the merchant or recipient, and it cannot confirm or block a transaction.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun HorizontalDividerLine() {
    androidx.compose.material3.HorizontalDivider()
}

private fun displayablePayload(rawContent: String, kind: QrPayloadKind): String {
    if (kind != QrPayloadKind.WIFI) return rawContent.ifBlank { "Unavailable" }
    return rawContent.replace(Regex("(?i)(P:)([^;]*)"), "$1[hidden]")
}

private fun historyTone(category: String): GlowTone = when (category.uppercase()) {
    "MALICIOUS", "HIGH_RISK" -> GlowTone.DANGER
    "SUSPICIOUS", "UNVERIFIED", "UNKNOWN" -> GlowTone.WARNING
    else -> GlowTone.SAFE
}

private fun shortCategory(category: String): String = category.replace('_', ' ').lowercase().replaceFirstChar { it.uppercase() }

private fun QrResultState.displayLabel(): String = when (this) {
    QrResultState.CONFIRMED_THREAT_MATCH -> "Confirmed threat match"
    QrResultState.SUSPICIOUS_LOCAL_INDICATORS -> "Suspicious local indicators"
    QrResultState.NO_KNOWN_THREAT_DETECTED -> "No known threat detected"
    QrResultState.THREAT_INTELLIGENCE_UNAVAILABLE -> "Threat intelligence unavailable"
    QrResultState.THREAT_DATABASE_EXPIRED -> "Threat database expired"
    QrResultState.ONLINE_VERIFICATION_NOT_PERFORMED -> "Online verification not performed"
    QrResultState.ANALYSIS_ERROR -> "Analysis error"
}

private fun com.agisnet.data.qr.QrThreatIntelligenceState.displayLabel(): String = when (this) {
    com.agisnet.data.qr.QrThreatIntelligenceState.CURRENT -> "current local snapshot"
    com.agisnet.data.qr.QrThreatIntelligenceState.UNAVAILABLE -> "unavailable"
    com.agisnet.data.qr.QrThreatIntelligenceState.EXPIRED -> "expired"
    com.agisnet.data.qr.QrThreatIntelligenceState.NOT_APPLICABLE -> "not applicable for this payload"
}

private fun openUpiIntent(
    context: Context,
    payeeVpa: String,
    payeeName: String?,
    amount: String?,
    currency: String?,
    note: String?,
): Boolean {
    val parts = mutableListOf("pa=${URLEncoder.encode(payeeVpa, Charsets.UTF_8.name())}")
    payeeName?.let { parts += "pn=${URLEncoder.encode(it, Charsets.UTF_8.name())}" }
    amount?.let { parts += "am=${URLEncoder.encode(it, Charsets.UTF_8.name())}" }
    parts += "cu=${URLEncoder.encode(currency ?: "INR", Charsets.UTF_8.name())}"
    note?.let { parts += "tn=${URLEncoder.encode(it, Charsets.UTF_8.name())}" }
    val intent = Intent(Intent.ACTION_VIEW, "upi://pay?${parts.joinToString("&")}".toUri())
    intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    return try {
        context.startActivity(intent)
        true
    } catch (_: android.content.ActivityNotFoundException) {
        false
    } catch (_: SecurityException) {
        false
    }
}
