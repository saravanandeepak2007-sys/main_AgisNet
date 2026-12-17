package com.agisnet

import android.app.Application
import android.content.Context
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import com.agisnet.data.api.AgisNetApiClient
import com.agisnet.data.connectivity.ConnectivityObserver
import com.agisnet.data.security.KeystoreTokenStore
import com.agisnet.data.settings.ConnectionSettingsStore
import com.agisnet.ui.analysis.AnalysisViewModel

class AgisNetApplication : Application() {
    lateinit var container: AppContainer
        private set

    override fun onCreate() {
        super.onCreate()
        container = AppContainer(this)
    }
}

class AppContainer(context: Context) {
    val apiClient = AgisNetApiClient()
    val tokenStore = KeystoreTokenStore(context)
    val settingsStore = ConnectionSettingsStore.from(context)
    val connectivityObserver = ConnectivityObserver(context)
}

class AnalysisViewModelFactory(
    private val container: AppContainer,
) : ViewModelProvider.Factory {
    @Suppress("UNCHECKED_CAST")
    override fun <T : ViewModel> create(modelClass: Class<T>): T {
        if (modelClass.isAssignableFrom(AnalysisViewModel::class.java)) {
            return AnalysisViewModel(
                apiClient = container.apiClient,
                tokenStore = container.tokenStore,
                settingsStore = container.settingsStore,
                connectivityObserver = container.connectivityObserver,
            ) as T
        }
        throw IllegalArgumentException("Unknown ViewModel class")
    }
}

