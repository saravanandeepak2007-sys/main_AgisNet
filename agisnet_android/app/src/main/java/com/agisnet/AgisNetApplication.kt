package com.agisnet

import android.app.Application
import android.content.Context
import android.util.Log
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import com.agisnet.data.analysis.AnalysisRepository
import com.agisnet.data.api.AgisNetApiClient
import com.agisnet.data.connectivity.ConnectivityObserver
import com.agisnet.data.local.AgisNetDatabase
import com.agisnet.data.local.AnalyzedMessageRepository
import com.agisnet.data.local.QrScanHistoryRepository
import com.agisnet.data.qr.intel.QrThreatLookup
import com.agisnet.data.offline.LocalRulesEngine
import com.agisnet.data.offline.OfflineAnalysisEngine
import com.agisnet.data.security.KeystoreFieldEncryptor
import com.agisnet.data.security.KeystoreTokenStore
import com.agisnet.data.settings.ConnectionSettingsStore
import com.agisnet.data.settings.SmsProtectionSettingsStore
import com.agisnet.notifications.SmsNotificationManager
import com.agisnet.ui.analysis.AnalysisViewModel
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

class AgisNetApplication : Application() {
    lateinit var container: AppContainer
        private set
    private val applicationScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onCreate() {
        super.onCreate()
        SmsNotificationManager.createChannel(this)
        container = AppContainer(this)
        applicationScope.launch {
            try {
                container.messageRepository.migrateLegacyPlaintextRows()
            } catch (_: Exception) {
                Log.w(TAG, "Local message migration could not be completed")
            }
        }
    }

    private companion object {
        const val TAG = "AgisNetApp"
    }
}

class AppContainer(context: Context) {
    val apiClient = AgisNetApiClient()
    val tokenStore = KeystoreTokenStore(context)
    val settingsStore = ConnectionSettingsStore.from(context)
    val smsProtectionSettingsStore = SmsProtectionSettingsStore.from(context)
    val connectivityObserver = ConnectivityObserver(context)
    val database = AgisNetDatabase.create(context)
    val messageRepository = AnalyzedMessageRepository(
        dao = database.analyzedMessageDao(),
        fieldProtector = KeystoreFieldEncryptor(),
    )
    val analysisRepository = AnalysisRepository(apiClient, tokenStore)
    val offlineEngine: OfflineAnalysisEngine = LocalRulesEngine()
    val qrScanHistoryRepository = QrScanHistoryRepository(database.qrScanHistoryDao())
    // No source license or pinned signing key is configured, so QR threat intelligence is unavailable.
    val qrThreatLookup: QrThreatLookup? = null
}

class AnalysisViewModelFactory(
    private val container: AppContainer,
) : ViewModelProvider.Factory {
    @Suppress("UNCHECKED_CAST")
    override fun <T : ViewModel> create(modelClass: Class<T>): T {
        if (modelClass.isAssignableFrom(AnalysisViewModel::class.java)) {
            return AnalysisViewModel(
                tokenStore = container.tokenStore,
                settingsStore = container.settingsStore,
                connectivityObserver = container.connectivityObserver,
                analysisRepository = container.analysisRepository,
                messageRepository = container.messageRepository,
                offlineEngine = container.offlineEngine,
            ) as T
        }
        throw IllegalArgumentException("Unknown ViewModel class")
    }
}
