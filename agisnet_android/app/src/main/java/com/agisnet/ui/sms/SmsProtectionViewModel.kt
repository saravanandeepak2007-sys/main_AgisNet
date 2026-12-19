package com.agisnet.ui.sms

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.content.ContextCompat
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.agisnet.BuildConfig
import com.agisnet.data.security.KeystoreTokenStore
import com.agisnet.data.settings.BackendUrlPolicy
import com.agisnet.data.settings.ConnectionSettingsStore
import com.agisnet.data.settings.SmsProtectionSettingsStore
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

data class SmsProtectionUiState(
    val enabled: Boolean = false,
    val consentAccepted: Boolean = false,
    val smsPermissionGranted: Boolean = false,
    val notificationPermissionGranted: Boolean = false,
    val notificationsRequired: Boolean = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU,
    val backendConfigured: Boolean = false,
    val tokenConfigured: Boolean = false,
    val showConsentDialog: Boolean = false,
) {
    val permissionSnapshot: SmsPermissionSnapshot
        get() = SmsPermissionSnapshot(
            smsGranted = smsPermissionGranted,
            notificationGranted = notificationPermissionGranted,
            notificationsRequired = notificationsRequired,
        )

    val status: SmsProtectionStatus
        get() = SmsProtectionStatusResolver.resolve(
            enabled = enabled,
            permissions = permissionSnapshot,
            backendConfigured = backendConfigured,
            tokenConfigured = tokenConfigured,
        )
}

class SmsProtectionViewModel(
    private val context: Context,
    private val settingsStore: SmsProtectionSettingsStore,
    private val connectionSettingsStore: ConnectionSettingsStore,
    private val tokenStore: KeystoreTokenStore,
) : ViewModel() {
    private val mutableState = MutableStateFlow(
        SmsProtectionUiState(tokenConfigured = tokenStore.hasToken()),
    )
    val state = mutableState.asStateFlow()

    init {
        viewModelScope.launch {
            settingsStore.enabled.collect { enabled ->
                mutableState.update { it.copy(enabled = enabled) }
            }
        }
        viewModelScope.launch {
            settingsStore.consentAccepted.collect { accepted ->
                mutableState.update { it.copy(consentAccepted = accepted) }
            }
        }
        viewModelScope.launch {
            connectionSettingsStore.backendUrl.collect { savedUrl ->
                val resolved = BackendUrlPolicy.resolveBaseUrl(
                    savedUrl = savedUrl,
                    defaultUrl = defaultBackendUrl(),
                    allowEmulatorHttp = BuildConfig.DEBUG,
                )
                mutableState.update { it.copy(backendConfigured = BackendUrlPolicy.isValid(resolved, BuildConfig.DEBUG)) }
            }
        }
        refreshPermissions()
    }

    fun refreshPermissions() {
        val smsGranted = ContextCompat.checkSelfPermission(
            context,
            Manifest.permission.RECEIVE_SMS,
        ) == PackageManager.PERMISSION_GRANTED
        val notificationGranted = Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
            ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
        mutableState.update {
            it.copy(
                smsPermissionGranted = smsGranted,
                notificationPermissionGranted = notificationGranted,
                notificationsRequired = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU,
                tokenConfigured = tokenStore.hasToken(),
            )
        }
    }

    fun showConsentDialog() {
        mutableState.update { it.copy(showConsentDialog = true) }
    }

    fun dismissConsentDialog() {
        mutableState.update { it.copy(showConsentDialog = false) }
    }

    fun acceptConsent() {
        viewModelScope.launch {
            settingsStore.setConsentAccepted(true)
            mutableState.update { it.copy(consentAccepted = true, showConsentDialog = false) }
        }
    }

    fun setEnabled(enabled: Boolean) {
        viewModelScope.launch {
            settingsStore.setEnabled(enabled)
            mutableState.update { it.copy(enabled = enabled) }
        }
    }
}

class SmsProtectionViewModelFactory(
    private val context: Context,
    private val settingsStore: SmsProtectionSettingsStore,
    private val connectionSettingsStore: ConnectionSettingsStore,
    private val tokenStore: KeystoreTokenStore,
) : ViewModelProvider.Factory {
    @Suppress("UNCHECKED_CAST")
    override fun <T : ViewModel> create(modelClass: Class<T>): T {
        return SmsProtectionViewModel(
            context = context.applicationContext,
            settingsStore = settingsStore,
            connectionSettingsStore = connectionSettingsStore,
            tokenStore = tokenStore,
        ) as T
    }
}

private fun defaultBackendUrl(): String {
    val configured = BuildConfig.BACKEND_BASE_URL.trim().trimEnd('/')
    return if (BackendUrlPolicy.isValid(configured, BuildConfig.DEBUG)) configured else ""
}
