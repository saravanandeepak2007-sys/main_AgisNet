package com.agisnet.data.email

import com.agisnet.BuildConfig
import com.agisnet.data.api.AgisNetApiClient
import com.agisnet.data.api.GmailConnectionDto
import com.agisnet.data.api.GmailMessageDto
import com.agisnet.data.settings.BackendUrlPolicy
import com.agisnet.data.settings.ConnectionSettingsStore
import com.agisnet.data.security.InstallTokenStore
import kotlinx.coroutines.flow.first

interface GmailConnectionDataSource {
    suspend fun startOAuth(): String
    suspend fun connections(): List<GmailConnectionDto>
    suspend fun consent(connectionId: String, enabled: Boolean): GmailConnectionDto
    suspend fun sync(connectionId: String)
    suspend fun messages(connectionId: String): List<GmailMessageDto>
    suspend fun disconnect(connectionId: String): String
}

class GmailConnectionRepository(
    private val api: AgisNetApiClient,
    private val tokenStore: InstallTokenStore,
    private val settingsStore: ConnectionSettingsStore,
) : GmailConnectionDataSource {
    override suspend fun startOAuth(): String {
        val (url, token) = credentials()
        val result = api.startGmailOAuth(url, token)
        val uri = runCatching { java.net.URI(result.authorizationUrl) }.getOrNull()
        require(uri?.scheme == "https" && uri.host == "accounts.google.com" && uri.userInfo == null) {
            "Gmail authorization URL is invalid"
        }
        return result.authorizationUrl
    }

    override suspend fun connections(): List<GmailConnectionDto> {
        val (url, token) = credentials()
        return api.getGmailConnections(url, token).connections
    }

    override suspend fun consent(connectionId: String, enabled: Boolean): GmailConnectionDto {
        val (url, token) = credentials()
        return api.setGmailCloudConsent(url, token, connectionId, enabled)
    }

    override suspend fun sync(connectionId: String) {
        val (url, token) = credentials()
        api.syncGmail(url, token, connectionId)
    }

    override suspend fun messages(connectionId: String): List<GmailMessageDto> {
        val (url, token) = credentials()
        return api.getGmailMessages(url, token, connectionId).messages
    }

    override suspend fun disconnect(connectionId: String): String {
        val (url, token) = credentials()
        return api.disconnectGmail(url, token, connectionId).status
    }

    private suspend fun credentials(): Pair<String, String> {
        val url = BackendUrlPolicy.resolveBaseUrl(
            savedUrl = settingsStore.backendUrl.first(),
            defaultUrl = BuildConfig.BACKEND_BASE_URL,
            allowEmulatorHttp = BuildConfig.DEBUG,
        )
        require(url.isNotBlank() && BackendUrlPolicy.isValid(url, BuildConfig.DEBUG)) {
            "Configure a valid AgisNet backend URL first"
        }
        val token = tokenStore.readToken()
        require(!token.isNullOrBlank()) { "Configure an AgisNet install token first" }
        return url to token
    }
}
