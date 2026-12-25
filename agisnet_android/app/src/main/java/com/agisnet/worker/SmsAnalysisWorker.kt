package com.agisnet.worker

import android.content.Context
import android.util.Log
import androidx.work.BackoffPolicy
import androidx.work.CoroutineWorker
import androidx.work.Data
import androidx.work.OneTimeWorkRequest
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkerParameters
import com.agisnet.AgisNetApplication
import com.agisnet.BuildConfig
import com.agisnet.data.analysis.AnalysisStatus
import com.agisnet.data.settings.BackendUrlPolicy
import com.agisnet.data.sms.SmsAnalysisProcessor
import com.agisnet.data.sms.SmsAnalysisWorkerRetryPolicy
import com.agisnet.data.sms.SmsProcessingOutcome
import com.agisnet.notifications.SmsNotificationManager
import kotlinx.coroutines.flow.first
import java.util.concurrent.TimeUnit

class SmsAnalysisWorker(
    appContext: Context,
    workerParams: WorkerParameters,
) : CoroutineWorker(appContext, workerParams) {
    override suspend fun doWork(): Result {
        val recordId = inputData.getString(KEY_RECORD_ID) ?: return Result.failure()
        val application = applicationContext as? AgisNetApplication ?: return Result.failure()
        logDebug("SMS analysis worker started")
        val container = application.container
        val processor = SmsAnalysisProcessor(
            getRecord = container.messageRepository::getById,
            protectionEnabled = { container.smsProtectionSettingsStore.enabled.first() },
            getBackendUrl = {
                BackendUrlPolicy.resolveBaseUrl(
                    savedUrl = container.settingsStore.backendUrl.first(),
                    defaultUrl = BuildConfig.BACKEND_BASE_URL,
                    allowEmulatorHttp = BuildConfig.DEBUG,
                )
            },
            analyze = { message, baseUrl ->
                container.analysisRepository.analyze(
                    message = message,
                    kind = "sms",
                    backendUrl = baseUrl,
                    allowEmulatorHttp = BuildConfig.DEBUG,
                )
            },
            persistResult = { id, result ->
                container.messageRepository.applyResult(id, result, System.currentTimeMillis())
            },
            connectivityState = { container.connectivityObserver.connectivityState() },
            offlineEngine = container.offlineEngine,
            persistOfflineResult = { id, offlineResult ->
                val record = container.messageRepository.getById(id) ?: return@SmsAnalysisProcessor
                container.messageRepository.saveOfflineRulesResult(
                    source = record.source,
                    messageText = record.messageText,
                    sender = record.sender,
                    receivedAtMillis = record.receivedAtMillis,
                    dedupeKey = record.dedupeKey,
                    result = offlineResult,
                    analyzedAtMillis = System.currentTimeMillis(),
                )
            },
        )
        return when (processor.process(recordId, runAttemptCount)) {
            SmsProcessingOutcome.Retry -> {
                logDebug("SMS analysis will retry")
                Result.retry()
            }
            SmsProcessingOutcome.Finished -> {
                val updatedRecord = container.messageRepository.getById(recordId)
                logDebug(
                    "SMS analysis finished status=${updatedRecord?.status ?: "MISSING"} " +
                        "category=${updatedRecord?.category ?: "UNKNOWN"}",
                )
                if (updatedRecord?.status == AnalysisStatus.COMPLETED) {
                    SmsNotificationManager.notifyForCompletedMessage(applicationContext, updatedRecord)
                }
                Result.success()
            }
        }
    }

    companion object {
        const val KEY_RECORD_ID = "record_id"
        const val SMS_WORK_TAG = "agisnet-sms-analysis"
        private const val TAG = "AgisNetSmsWorker"

        fun uniqueWorkName(recordId: String): String = "agisnet-sms-analysis-$recordId"

        fun request(recordId: String): OneTimeWorkRequest =
            OneTimeWorkRequestBuilder<SmsAnalysisWorker>()
                .setInputData(Data.Builder().putString(KEY_RECORD_ID, recordId).build())
                .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 30, TimeUnit.SECONDS)
                .addTag(SMS_WORK_TAG)
                .build()

        fun shouldRetry(failure: com.agisnet.data.analysis.AnalysisExecutionResult.Failure, attempt: Int): Boolean =
            SmsAnalysisWorkerRetryPolicy.shouldRetry(failure, attempt)
    }

    private fun logDebug(message: String) {
        if (BuildConfig.DEBUG) Log.i(TAG, message)
    }
}
