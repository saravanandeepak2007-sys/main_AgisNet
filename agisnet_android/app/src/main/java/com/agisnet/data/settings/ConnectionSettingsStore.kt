package com.agisnet.data.settings

import android.content.Context
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.core.DataStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

private val Context.agisNetPreferences by preferencesDataStore(name = "agisnet_connection")

class ConnectionSettingsStore(private val dataStore: DataStore<Preferences>) {
    val backendUrl: Flow<String?> = dataStore.data.map { preferences ->
        if (com.agisnet.BuildConfig.STAGING) com.agisnet.BuildConfig.BACKEND_BASE_URL else preferences[BACKEND_URL]
    }

    suspend fun saveBackendUrl(value: String) {
        if (com.agisnet.BuildConfig.STAGING) return
        dataStore.edit { preferences ->
            preferences[BACKEND_URL] = value
        }
    }

    companion object {
        private val BACKEND_URL = stringPreferencesKey("backend_url")

        fun from(context: Context): ConnectionSettingsStore =
            ConnectionSettingsStore(context.agisNetPreferences)
    }
}
