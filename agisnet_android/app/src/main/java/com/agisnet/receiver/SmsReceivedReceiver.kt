package com.agisnet.receiver

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build
import android.provider.Telephony
import android.util.Log
import androidx.work.ExistingWorkPolicy
import androidx.work.WorkManager
import com.agisnet.AgisNetApplication
import com.agisnet.BuildConfig
import com.agisnet.data.analysis.MessageSource
import com.agisnet.data.local.AnalyzedMessageRepository
import com.agisnet.data.sms.SmsBroadcastParser
import com.agisnet.data.settings.SmsProtectionSettingsStore
import com.agisnet.worker.SmsAnalysisWorker
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

class SmsReceivedReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Telephony.Sms.Intents.SMS_RECEIVED_ACTION) return
        logDebug("Incoming SMS broadcast received")

        val pendingResult = goAsync()
        val appContext = context.applicationContext
        CoroutineScope(SupervisorJob() + Dispatchers.IO).launch {
            try {
                val application = appContext as? AgisNetApplication ?: return@launch
                if (!SmsProtectionSettingsStore.from(appContext).enabled.first()) {
                    logDebug("Incoming SMS ignored because protection is off")
                    return@launch
                }

                val pdus = getPdus(intent) ?: run {
                    logDebug("Incoming SMS could not be parsed: missing PDU data")
                    return@launch
                }
                val format = intent.getStringExtra(EXTRA_FORMAT)
                val parsed = SmsBroadcastParser.parse(pdus, format) ?: run {
                    logDebug("Incoming SMS could not be parsed")
                    return@launch
                }

                val messageRepository = application.container.messageRepository
                val dedupeKey = AnalyzedMessageRepository.dedupeKey(
                    source = MessageSource.SMS,
                    sender = parsed.sender,
                    messageText = parsed.body,
                    receivedAtMillis = parsed.receivedAtMillis,
                )
                val record = messageRepository.createPending(
                    source = MessageSource.SMS,
                    messageText = parsed.body,
                    sender = parsed.sender,
                    receivedAtMillis = parsed.receivedAtMillis,
                    dedupeKey = dedupeKey,
                ) ?: return@launch
                if (record.status != com.agisnet.data.analysis.AnalysisStatus.PENDING) {
                    logDebug("Incoming SMS already stored; analysis work not enqueued")
                    return@launch
                }

                WorkManager.getInstance(appContext).enqueueUniqueWork(
                    SmsAnalysisWorker.uniqueWorkName(record.id),
                    ExistingWorkPolicy.KEEP,
                    SmsAnalysisWorker.request(record.id),
                )
                logDebug("Incoming SMS saved; analysis work enqueued")
            } catch (error: CancellationException) {
                throw error
            } catch (_: Exception) {
                Log.e(TAG, "Incoming SMS could not be queued for analysis")
            } finally {
                pendingResult.finish()
            }
        }
    }

    private fun logDebug(message: String) {
        if (BuildConfig.DEBUG) Log.i(TAG, message)
    }

    private companion object {
        const val EXTRA_FORMAT = "format"
        const val EXTRA_PDUS = "pdus"
        const val TAG = "AgisNetSmsReceiver"
    }

    @Suppress("DEPRECATION")
    private fun getPdus(intent: Intent): Array<*>? {
        val extras = intent.extras ?: return null
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            extras.getSerializable(EXTRA_PDUS, Array<ByteArray>::class.java)
        } else {
            extras.get(EXTRA_PDUS) as? Array<*>
        }
    }
}
