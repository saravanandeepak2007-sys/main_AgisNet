package com.agisnet.data.settings

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

private val Context.agisNetSmsProtectionPreferences by preferencesDataStore(
    name = "agisnet_sms_protection",
)

class SmsProtectionSettingsStore(private val dataStore: DataStore<Preferences>) {
    val enabled: Flow<Boolean> = dataStore.data.map { preferences ->
        preferences[SMS_PROTECTION_ENABLED] == true
    }

    val consentAccepted: Flow<Boolean> = dataStore.data.map { preferences ->
        preferences[SMS_PROTECTION_CONSENT_ACCEPTED] == true
    }

    suspend fun setEnabled(value: Boolean) {
        dataStore.edit { preferences ->
            if (value) {
                preferences[SMS_PROTECTION_ENABLED] = true
            } else {
                preferences.remove(SMS_PROTECTION_ENABLED)
            }
        }
    }

    suspend fun setConsentAccepted(value: Boolean) {
        dataStore.edit { preferences ->
            if (value) {
                preferences[SMS_PROTECTION_CONSENT_ACCEPTED] = true
            } else {
                preferences.remove(SMS_PROTECTION_CONSENT_ACCEPTED)
            }
        }
    }

    companion object {
        private val SMS_PROTECTION_ENABLED = booleanPreferencesKey("sms_protection_enabled")
        private val SMS_PROTECTION_CONSENT_ACCEPTED = booleanPreferencesKey("sms_protection_consent_accepted")

        fun from(context: Context): SmsProtectionSettingsStore =
            SmsProtectionSettingsStore(context.agisNetSmsProtectionPreferences)
    }
}
