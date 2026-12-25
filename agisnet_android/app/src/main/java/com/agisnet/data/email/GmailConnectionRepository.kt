package com.agisnet.data.email

import com.agisnet.BuildConfig
import com.agisnet.data.api.AgisNetApiClient
import com.agisnet.data.api.GmailConnectionDto
import com.agisnet.data.api.GmailMessageDto
import com.agisnet.data.api.GmailMessageListDto
import com.agisnet.data.api.InvalidBackendResponseException
import com.agisnet.data.settings.BackendUrlPolicy
import com.agisnet.data.settings.ConnectionSettingsStore
import com.agisnet.data.security.InstallTokenStore
import kotlinx.coroutines.flow.first

interface GmailConnectionDataSource {
    suspend fun startOAuth(): String
    suspend fun connections(): List<GmailConnectionDto>
    suspend fun consent(connectionId: String, enabled: Boolean): GmailConnectionDto
    suspend fun externalUrlConsent(connectionId: String, enabled: Boolean): GmailConnectionDto
    suspend fun fullContentConsent(connectionId: String, enabled: Boolean): GmailConnectionDto
    suspend fun sync(connectionId: String)
    suspend fun messages(connectionId: String): List<GmailMessageDto>
    suspend fun messagePage(connectionId: String, pageToken: String? = null): GmailMessageListDto =
        GmailMessageListDto(messages(connectionId), null)
    suspend fun analyzeMessage(connectionId: String, messageId: String): GmailMessageDto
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
        require(uri?.scheme == "https" && uri.host == "accounts.google.com" && uri.userInfo == null &&
            uri.port == -1 && uri.rawPath == "/o/oauth2/v2/auth" && uri.rawFragment == null &&
            !uri.rawQuery.isNullOrBlank()) {
            "Gmail authorization URL is invalid"
        }
        return result.authorizationUrl
    }

    override suspend fun connections(): List<GmailConnectionDto> {
        val (url, token) = credentials()
        val rows = api.getGmailConnections(url, token).connections
        if (rows.distinctBy { it.id }.size != rows.size) throw InvalidBackendResponseException()
        return rows.onEach { it.checked(it.id) }
    }

    private fun GmailConnectionDto.checked(expectedId: String): GmailConnectionDto {
        if (id != expectedId || !id.matches(Regex("[0-9a-fA-F-]{36}")) ||
            status !in setOf("connected", "reauth_required", "revocation_pending") ||
            (!fullContentConsent && (cloudAnalysisConsent || externalUrlAnalysisConsent))
        ) throw InvalidBackendResponseException()
        return this
    }

    private fun GmailMessageDto.checked(): GmailMessageDto {
        if (!id.matches(Regex("[A-Za-z0-9_-]{1,128}")) ||
            (analysisStatus == "completed") != (analysisResult != null) ||
            (analysisResult != null && completeness != "full_text")
        ) throw InvalidBackendResponseException()
        return this
    }

    override suspend fun consent(connectionId: String, enabled: Boolean): GmailConnectionDto {
        val (url, token) = credentials()
        return api.setGmailCloudConsent(url, token, connectionId, enabled).checked(connectionId)
    }

    override suspend fun externalUrlConsent(connectionId: String, enabled: Boolean): GmailConnectionDto {
        val (url, token) = credentials()
        return api.setGmailExternalUrlConsent(url, token, connectionId, enabled).checked(connectionId)
    }

    override suspend fun fullContentConsent(connectionId: String, enabled: Boolean): GmailConnectionDto {
        val (url, token) = credentials()
        return api.setGmailFullContentConsent(url, token, connectionId, enabled).checked(connectionId)
    }

    override suspend fun sync(connectionId: String) {
        val (url, token) = credentials()
        val result = api.syncGmail(url, token, connectionId)
        if (result.processed < 0 || result.metadataOnly != result.processed) throw InvalidBackendResponseException()
    }

    override suspend fun messages(connectionId: String): List<GmailMessageDto> {
        return messagePage(connectionId).messages
    }

    override suspend fun messagePage(connectionId: String, pageToken: String?): GmailMessageListDto {
        val (url, token) = credentials()
        val page = api.getGmailMessages(url, token, connectionId, pageToken)
        if (page.messages.distinctBy { it.id }.size != page.messages.size ||
            (page.nextPageToken != null && (page.nextPageToken == pageToken ||
                !page.nextPageToken.matches(Regex("[A-Za-z0-9_-]{1,32}"))))
        ) throw InvalidBackendResponseException()
        page.messages.forEach { it.checked() }
        return page
    }

    override suspend fun analyzeMessage(connectionId: String, messageId: String): GmailMessageDto {
        val (url, token) = credentials()
        return api.analyzeGmailMessage(url, token, connectionId, messageId).checked()
    }

    override suspend fun disconnect(connectionId: String): String {
        val (url, token) = credentials()
        val status = api.disconnectGmail(url, token, connectionId).status
        if (status !in setOf("disconnected", "revocation_pending")) throw InvalidBackendResponseException()
        return status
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
