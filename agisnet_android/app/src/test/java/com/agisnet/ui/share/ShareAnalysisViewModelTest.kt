package com.agisnet.ui.share

import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.emptyPreferences
import androidx.lifecycle.ViewModelStore
import com.agisnet.data.analysis.AnalysisExecutionResult
import com.agisnet.data.analysis.AnalysisRunner
import com.agisnet.data.analysis.AnalysisStatus
import com.agisnet.data.analysis.FailureKind
import com.agisnet.data.analysis.MessageCategory
import com.agisnet.data.connectivity.ConnectivitySource
import com.agisnet.data.connectivity.ConnectivityState
import com.agisnet.data.local.AnalyzedMessageEntity
import com.agisnet.data.local.AnalyzedMessageDao
import com.agisnet.data.local.AnalyzedMessageRepository
import com.agisnet.data.offline.AnalysisMode
import com.agisnet.data.offline.OfflineAnalysisEngine
import com.agisnet.data.offline.OfflineAnalysisResult
import com.agisnet.data.offline.OfflineIndicator
import com.agisnet.data.security.MessageFieldProtector
import com.agisnet.data.settings.ConnectionSettingsStore
import com.agisnet.data.share.SharedIntentPayload
import com.agisnet.data.share.SharedIntentItem
import com.agisnet.data.share.SharedIntentItemKind
import com.agisnet.data.share.SharedIntentAttachment
import com.agisnet.data.share.SharedItemCategory
import com.agisnet.data.share.SharedItemStatus
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ShareAnalysisViewModelTest {
    private class RecordingAnalysisRunner : AnalysisRunner {
        var callCount = 0

        override suspend fun analyze(
            message: String,
            kind: String,
            backendUrl: String,
            allowEmulatorHttp: Boolean,
        ): AnalysisExecutionResult {
            callCount++
            return AnalysisExecutionResult.Failure(FailureKind.BACKEND_FAILURE)
        }
    }

    private class InMemoryPreferencesDataStore : DataStore<Preferences> {
        private val preferences = MutableStateFlow(emptyPreferences())

        override val data: Flow<Preferences> = preferences

        override suspend fun updateData(
            transform: suspend (t: Preferences) -> Preferences,
        ): Preferences {
            val updated = transform(preferences.value)
            preferences.value = updated
            return updated
        }
    }

    private class InMemoryMessageDao : AnalyzedMessageDao {
        private val rows = linkedMapOf<String, AnalyzedMessageEntity>()

        override suspend fun insertIfAbsent(message: AnalyzedMessageEntity): Long {
            if (rows.values.any { it.dedupeKey == message.dedupeKey }) return -1L
            rows[message.id] = message
            return 1L
        }

        override fun observeAll(): Flow<List<AnalyzedMessageEntity>> = flowOf(rows.values.toList())
        override fun observeById(id: String): Flow<AnalyzedMessageEntity?> = flowOf(rows[id])
        override suspend fun getById(id: String): AnalyzedMessageEntity? = rows[id]
        override suspend fun countByDedupeKey(dedupeKey: String): Int = rows.values.count { it.dedupeKey == dedupeKey }
        override suspend fun getByDedupeKey(dedupeKey: String): AnalyzedMessageEntity? =
            rows.values.firstOrNull { it.dedupeKey == dedupeKey }

        override suspend fun updateAnalysis(
            id: String,
            status: AnalysisStatus,
            category: MessageCategory,
            riskScore: Int?,
            confidence: Double?,
            riskLevel: String?,
            summary: String?,
            errorKind: String?,
            analyzedAtMillis: Long?,
            analysisMode: com.agisnet.data.offline.AnalysisMode,
        ) {
            val current = rows[id] ?: return
            rows[id] = current.copy(
                status = status,
                category = category,
                riskScore = riskScore,
                confidence = confidence,
                riskLevel = riskLevel,
                summary = summary,
                errorKind = errorKind,
                analyzedAtMillis = analyzedAtMillis,
                analysisMode = analysisMode,
            )
        }

        override suspend fun deleteById(id: String) {
            rows.remove(id)
        }

        override suspend fun deleteAll() {
            rows.clear()
        }

        override suspend fun getRowsNeedingEncryption(): List<AnalyzedMessageEntity> =
            rows.values.filter {
                !it.messageText.startsWith("encv1:") || (it.sender != null && !it.sender.startsWith("encv1:"))
            }

        override suspend fun updateEncryptedFieldsIfLegacy(
            id: String,
            messageText: String,
            sender: String?,
        ): Int {
            val current = rows[id] ?: return 0
            rows[id] = current.copy(messageText = messageText, sender = sender)
            return 1
        }
    }

    private class TestMessageProtector : MessageFieldProtector {
        override fun encrypt(value: String?): String? = value?.let { "encv1:test:$it" }
        override fun decryptOrLegacy(value: String?): String? =
            value?.removePrefix("encv1:test:")

        override fun isEncrypted(value: String?): Boolean = value?.startsWith("encv1:") == true
    }

    private class FakeConnectivitySource(initialState: ConnectivityState) : ConnectivitySource {
        private val state = MutableStateFlow(initialState)

        override fun observe(): Flow<ConnectivityState> = state

        override fun connectivityState(): ConnectivityState = state.value
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    private fun assertShareRouting(connectivity: ConnectivityState, expectedOffline: Boolean) = runTest {
        Dispatchers.setMain(StandardTestDispatcher(testScheduler))
        val testDispatcher = StandardTestDispatcher(testScheduler)
        val runner = RecordingAnalysisRunner()
        var offlineCalls = 0
        val offlineEngine = OfflineAnalysisEngine {
            offlineCalls++
            OfflineAnalysisResult(
                category = MessageCategory.UNCERTAIN,
                summary = "Synthetic local analysis result.",
                indicators = listOf(OfflineIndicator("synthetic", "Test indicator", "Synthetic evidence.")),
            )
        }
        val viewModel = ShareAnalysisViewModel(
            analysisRunner = runner,
            messageRepository = AnalyzedMessageRepository(InMemoryMessageDao(), TestMessageProtector()),
            settingsStore = ConnectionSettingsStore(InMemoryPreferencesDataStore()),
            connectivityObserver = FakeConnectivitySource(connectivity),
            offlineEngine = offlineEngine,
            offlineDispatcher = testDispatcher,
        )
        val viewModelStore = ViewModelStore().apply { put("share-routing", viewModel) }

        try {
            viewModel.handleIncomingPayload(
                SharedIntentPayload(
                    action = "android.intent.action.SEND",
                    type = "text/plain",
                    packageName = "synthetic.test",
                    subject = null,
                    textParts = listOf("Synthetic share content for routing test."),
                ),
            )
            runCurrent()
            viewModel.analyze()
            advanceUntilIdle()

            if (expectedOffline) {
                assertEquals(0, runner.callCount)
                assertEquals(1, offlineCalls)
                assertEquals(AnalysisMode.OFFLINE_LOCAL_RULES, viewModel.state.value.analysisMode)
                assertEquals("Synthetic local analysis result.", viewModel.state.value.offlineSummary)
                assertEquals(null, viewModel.state.value.error)
            } else {
                assertEquals(1, runner.callCount)
                assertEquals(0, offlineCalls)
                assertEquals(AnalysisMode.ONLINE_CLOUD, viewModel.state.value.analysisMode)
                assertEquals(null, viewModel.state.value.offlineSummary)
                assertEquals(FailureKind.BACKEND_FAILURE.name, viewModel.state.value.error)
            }
        } finally {
            viewModelStore.clear()
            Dispatchers.resetMain()
        }
    }

    @Test
    fun shareOfflineUsesLocalRulesOnly() = assertShareRouting(ConnectivityState.OFFLINE, expectedOffline = true)

    @Test
    fun shareUnknownAttemptsCloudAndPreservesCloudFailure() =
        assertShareRouting(ConnectivityState.UNKNOWN, expectedOffline = false)

    @Test
    fun shareOnlineAttemptsCloud() = assertShareRouting(ConnectivityState.ONLINE, expectedOffline = false)

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun incomingShareRequiresExplicitAnalyzeActionToSubmit() = runTest {
        Dispatchers.setMain(StandardTestDispatcher(testScheduler))
        val analysisRunner = RecordingAnalysisRunner()
        val viewModel = ShareAnalysisViewModel(
            analysisRunner = analysisRunner,
            messageRepository = AnalyzedMessageRepository(InMemoryMessageDao(), TestMessageProtector()),
            settingsStore = ConnectionSettingsStore(InMemoryPreferencesDataStore()),
        )
        val viewModelStore = ViewModelStore().apply { put("share", viewModel) }

        try {
            viewModel.handleIncomingPayload(
                SharedIntentPayload(
                    action = "android.intent.action.SEND",
                    type = "text/plain",
                    packageName = "test.sender",
                    subject = null,
                    textParts = listOf("Synthetic message for preview"),
                ),
            )
            runCurrent()

            assertEquals("Synthetic message for preview", viewModel.state.value.text)
            assertTrue(viewModel.state.value.canAnalyze)
            assertFalse(viewModel.state.value.isAnalyzing)
            assertEquals(0, analysisRunner.callCount)

            viewModel.analyze()
            advanceUntilIdle()

            assertEquals(1, analysisRunner.callCount)
            assertEquals("Synthetic message for preview", viewModel.state.value.text)
            assertEquals(FailureKind.BACKEND_FAILURE.name, viewModel.state.value.error)
        } finally {
            viewModelStore.clear()
            Dispatchers.resetMain()
        }
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun processTextPayloadPreviewsWithoutSubmitting() = runTest {
        Dispatchers.setMain(StandardTestDispatcher(testScheduler))
        val analysisRunner = RecordingAnalysisRunner()
        val viewModel = ShareAnalysisViewModel(
            analysisRunner = analysisRunner,
            messageRepository = AnalyzedMessageRepository(InMemoryMessageDao(), TestMessageProtector()),
            settingsStore = ConnectionSettingsStore(InMemoryPreferencesDataStore()),
        )
        val viewModelStore = ViewModelStore().apply { put("share", viewModel) }

        try {
            viewModel.handleIncomingPayload(
                SharedIntentPayload(
                    action = "android.intent.action.PROCESS_TEXT",
                    type = "text/plain",
                    packageName = "com.example.browser",
                    subject = null,
                    textParts = listOf("Selected suspicious text https://example.test"),
                ),
            )
            runCurrent()

            assertEquals("Selected suspicious text https://example.test", viewModel.state.value.text)
            assertEquals("text selection", viewModel.state.value.entryPoint)
            assertTrue(viewModel.state.value.canAnalyze)
            assertEquals(0, analysisRunner.callCount)
        } finally {
            viewModelStore.clear()
            Dispatchers.resetMain()
        }
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun clearPreventsSubmissionAndResetsState() = runTest {
        Dispatchers.setMain(StandardTestDispatcher(testScheduler))
        val analysisRunner = RecordingAnalysisRunner()
        val viewModel = ShareAnalysisViewModel(
            analysisRunner = analysisRunner,
            messageRepository = AnalyzedMessageRepository(InMemoryMessageDao(), TestMessageProtector()),
            settingsStore = ConnectionSettingsStore(InMemoryPreferencesDataStore()),
        )
        val viewModelStore = ViewModelStore().apply { put("share", viewModel) }

        try {
            viewModel.handleIncomingPayload(
                SharedIntentPayload(
                    action = "android.intent.action.SEND",
                    type = "text/plain",
                    packageName = "test.sender",
                    subject = null,
                    textParts = listOf("Synthetic message for preview"),
                ),
            )
            runCurrent()
            viewModel.clear()
            viewModel.analyze()
            advanceUntilIdle()

            assertEquals("", viewModel.state.value.text)
            assertFalse(viewModel.state.value.canAnalyze)
            assertEquals(0, analysisRunner.callCount)
        } finally {
            viewModelStore.clear()
            Dispatchers.resetMain()
        }
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun duplicateAnalyzeDoesNotResubmitSameFingerprintAfterSuccess() = runTest {
        Dispatchers.setMain(StandardTestDispatcher(testScheduler))
        val analysisRunner = object : AnalysisRunner {
            var callCount = 0
            override suspend fun analyze(
                message: String,
                kind: String,
                backendUrl: String,
                allowEmulatorHttp: Boolean,
            ): AnalysisExecutionResult {
                callCount++
                return AnalysisExecutionResult.Success(
                    response = com.agisnet.data.api.AnalysisResponseDto(
                        contractVersion = "1.0",
                        riskScore = 10,
                        riskLevel = "low",
                        confidence = 0.9,
                        confidenceLevel = "high",
                        coverage = kotlinx.serialization.json.buildJsonObject { },
                        summary = "No threat found by checks that ran.",
                    ),
                    mapping = com.agisnet.data.analysis.AnalysisMapping(
                        category = MessageCategory.NORMAL,
                        riskScore = 10,
                        confidence = 0.9,
                        riskLevel = "low",
                        summary = "No threat found by checks that ran.",
                    ),
                )
            }
        }
        val viewModel = ShareAnalysisViewModel(
            analysisRunner = analysisRunner,
            messageRepository = AnalyzedMessageRepository(InMemoryMessageDao(), TestMessageProtector()),
            settingsStore = ConnectionSettingsStore(InMemoryPreferencesDataStore()),
        )
        val viewModelStore = ViewModelStore().apply { put("share", viewModel) }

        try {
            viewModel.handleIncomingPayload(
                SharedIntentPayload(
                    action = "android.intent.action.SEND",
                    type = "text/plain",
                    packageName = "test.sender",
                    subject = null,
                    textParts = listOf("Synthetic message for preview"),
                ),
            )
            runCurrent()
            viewModel.analyze()
            advanceUntilIdle()
            viewModel.analyze()
            advanceUntilIdle()

            assertEquals(1, analysisRunner.callCount)
            assertEquals(10, viewModel.state.value.result?.riskScore)
        } finally {
            viewModelStore.clear()
            Dispatchers.resetMain()
        }
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun blankPayloadIsUnsupportedAndNotSubmitted() = runTest {
        Dispatchers.setMain(StandardTestDispatcher(testScheduler))
        val analysisRunner = RecordingAnalysisRunner()
        val viewModel = ShareAnalysisViewModel(
            analysisRunner = analysisRunner,
            messageRepository = AnalyzedMessageRepository(InMemoryMessageDao(), TestMessageProtector()),
            settingsStore = ConnectionSettingsStore(InMemoryPreferencesDataStore()),
        )
        val viewModelStore = ViewModelStore().apply { put("share", viewModel) }

        try {
            viewModel.handleIncomingPayload(
                SharedIntentPayload(
                    action = "android.intent.action.PROCESS_TEXT",
                    type = "text/plain",
                    packageName = "com.example.browser",
                    subject = null,
                    textParts = listOf("   "),
                ),
            )
            runCurrent()
            viewModel.analyze()
            advanceUntilIdle()

            assertFalse(viewModel.state.value.canAnalyze)
            assertEquals(SharePreviewStatus.UNSUPPORTED, viewModel.state.value.previewStatus)
            assertEquals(0, analysisRunner.callCount)
        } finally {
            viewModelStore.clear()
            Dispatchers.resetMain()
        }
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun oversizedPayloadIsRejectedAndNotSubmitted() = runTest {
        Dispatchers.setMain(StandardTestDispatcher(testScheduler))
        val analysisRunner = RecordingAnalysisRunner()
        val viewModel = ShareAnalysisViewModel(
            analysisRunner = analysisRunner,
            messageRepository = AnalyzedMessageRepository(InMemoryMessageDao(), TestMessageProtector()),
            settingsStore = ConnectionSettingsStore(InMemoryPreferencesDataStore()),
        )
        val viewModelStore = ViewModelStore().apply { put("share", viewModel) }

        try {
            val oversized = "a".repeat(5_001)
            viewModel.handleIncomingPayload(
                SharedIntentPayload(
                    action = "android.intent.action.SEND",
                    type = "text/plain",
                    packageName = "com.example.app",
                    subject = null,
                    textParts = listOf(oversized),
                ),
            )
            runCurrent()
            viewModel.analyze()
            advanceUntilIdle()

            assertFalse(viewModel.state.value.canAnalyze)
            assertEquals(SharePreviewStatus.REJECTED, viewModel.state.value.previewStatus)
            assertEquals(0, analysisRunner.callCount)
        } finally {
            viewModelStore.clear()
            Dispatchers.resetMain()
        }
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun analyzeIsSingleFlightWhileRequestInProgress() = runTest {
        Dispatchers.setMain(StandardTestDispatcher(testScheduler))
        val gate = kotlinx.coroutines.CompletableDeferred<Unit>()
        val analysisRunner = object : AnalysisRunner {
            var callCount = 0
            override suspend fun analyze(
                message: String,
                kind: String,
                backendUrl: String,
                allowEmulatorHttp: Boolean,
            ): AnalysisExecutionResult {
                callCount++
                gate.await()
                return AnalysisExecutionResult.Failure(FailureKind.BACKEND_FAILURE)
            }
        }
        val viewModel = ShareAnalysisViewModel(
            analysisRunner = analysisRunner,
            messageRepository = AnalyzedMessageRepository(InMemoryMessageDao(), TestMessageProtector()),
            settingsStore = ConnectionSettingsStore(InMemoryPreferencesDataStore()),
        )
        val viewModelStore = ViewModelStore().apply { put("share", viewModel) }

        try {
            viewModel.handleIncomingPayload(
                SharedIntentPayload(
                    action = "android.intent.action.SEND",
                    type = "text/plain",
                    packageName = "test.sender",
                    subject = null,
                    textParts = listOf("Synthetic message for preview"),
                ),
            )
            runCurrent()
            viewModel.analyze()
            runCurrent()
            viewModel.analyze()
            runCurrent()

            assertEquals(1, analysisRunner.callCount)
            assertTrue(viewModel.state.value.isAnalyzing)

            gate.complete(Unit)
            advanceUntilIdle()
            assertFalse(viewModel.state.value.isAnalyzing)
        } finally {
            viewModelStore.clear()
            Dispatchers.resetMain()
        }
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun newShareReplacesPreviousPreviewState() = runTest {
        Dispatchers.setMain(StandardTestDispatcher(testScheduler))
        val analysisRunner = RecordingAnalysisRunner()
        val viewModel = ShareAnalysisViewModel(
            analysisRunner = analysisRunner,
            messageRepository = AnalyzedMessageRepository(InMemoryMessageDao(), TestMessageProtector()),
            settingsStore = ConnectionSettingsStore(InMemoryPreferencesDataStore()),
        )
        val viewModelStore = ViewModelStore().apply { put("share", viewModel) }

        try {
            viewModel.handleIncomingPayload(
                SharedIntentPayload(
                    action = "android.intent.action.SEND",
                    type = "text/plain",
                    packageName = "first.app",
                    subject = null,
                    textParts = listOf("First message"),
                ),
            )
            runCurrent()
            viewModel.handleIncomingPayload(
                SharedIntentPayload(
                    action = "android.intent.action.SEND",
                    type = "text/plain",
                    packageName = "second.app",
                    subject = null,
                    textParts = listOf("Second message"),
                ),
            )
            runCurrent()

            assertEquals("Second message", viewModel.state.value.text)
            assertEquals("second.app", viewModel.state.value.sourceApp)
            assertEquals(0, analysisRunner.callCount)
        } finally {
            viewModelStore.clear()
            Dispatchers.resetMain()
        }
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun attachmentOnlyShareNeverSubmitsToBackend() = runTest {
        Dispatchers.setMain(StandardTestDispatcher(testScheduler))
        val analysisRunner = RecordingAnalysisRunner()
        val viewModel = ShareAnalysisViewModel(
            analysisRunner = analysisRunner,
            messageRepository = AnalyzedMessageRepository(InMemoryMessageDao(), TestMessageProtector()),
            settingsStore = ConnectionSettingsStore(InMemoryPreferencesDataStore()),
        )
        val viewModelStore = ViewModelStore().apply { put("share", viewModel) }

        try {
            val attachment = SharedIntentAttachment(
                uri = "content://com.example.provider/doc/1",
                declaredMimeType = "image/png",
                displayNameHint = "synthetic.png",
                metadataReadable = true,
            )
            viewModel.handleIncomingPayload(
                SharedIntentPayload(
                    action = "android.intent.action.SEND",
                    type = "image/png",
                    packageName = "com.example.app",
                    subject = null,
                    textParts = emptyList(),
                    attachments = listOf(attachment),
                    items = listOf(SharedIntentItem(SharedIntentItemKind.ATTACHMENT, attachment = attachment)),
                ),
            )
            runCurrent()

            assertFalse(viewModel.state.value.canAnalyze)
            assertEquals(SharePreviewStatus.UNSUPPORTED, viewModel.state.value.previewStatus)
            assertEquals(1, viewModel.state.value.attachmentCount)
            assertEquals(SharedItemStatus.UNSUPPORTED, viewModel.state.value.items.single().status)

            viewModel.analyze()
            advanceUntilIdle()

            assertEquals(0, analysisRunner.callCount)
        } finally {
            viewModelStore.clear()
            Dispatchers.resetMain()
        }
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun mixedShareSubmitsOnlyTextAndNeverTheAttachmentUri() = runTest {
        Dispatchers.setMain(StandardTestDispatcher(testScheduler))
        val runner = object : AnalysisRunner {
            var callCount = 0
            var lastMessage: String? = null

            override suspend fun analyze(
                message: String,
                kind: String,
                backendUrl: String,
                allowEmulatorHttp: Boolean,
            ): AnalysisExecutionResult {
                callCount++
                lastMessage = message
                return AnalysisExecutionResult.Failure(FailureKind.BACKEND_FAILURE)
            }
        }
        val viewModel = ShareAnalysisViewModel(
            analysisRunner = runner,
            messageRepository = AnalyzedMessageRepository(InMemoryMessageDao(), TestMessageProtector()),
            settingsStore = ConnectionSettingsStore(InMemoryPreferencesDataStore()),
        )
        val viewModelStore = ViewModelStore().apply { put("share", viewModel) }

        try {
            val attachment = SharedIntentAttachment(
                uri = "content://com.example.provider/sensitive/1",
                declaredMimeType = "image/png",
                displayNameHint = "synthetic-secret.png",
                metadataReadable = true,
            )
            viewModel.handleIncomingPayload(
                SharedIntentPayload(
                    action = "android.intent.action.SEND_MULTIPLE",
                    type = "text/plain",
                    packageName = "com.example.app",
                    subject = null,
                    textParts = listOf("Synthetic analyzable text"),
                    attachments = listOf(attachment),
                    items = listOf(
                        SharedIntentItem(SharedIntentItemKind.TEXT, text = "Synthetic analyzable text"),
                        SharedIntentItem(SharedIntentItemKind.ATTACHMENT, attachment = attachment),
                    ),
                ),
            )
            runCurrent()
            assertEquals(0, runner.callCount)

            viewModel.analyze()
            advanceUntilIdle()

            assertEquals(1, runner.callCount)
            assertEquals("Synthetic analyzable text", runner.lastMessage)
            assertFalse(runner.lastMessage!!.contains("content://"))
            assertFalse(runner.lastMessage!!.contains("synthetic-secret"))
            assertEquals(1, viewModel.state.value.attachmentCount)
            assertEquals(
                SharedItemStatus.UNSUPPORTED,
                viewModel.state.value.items.first { it.category != SharedItemCategory.TEXT }.status,
            )
        } finally {
            viewModelStore.clear()
            Dispatchers.resetMain()
        }
    }
}
