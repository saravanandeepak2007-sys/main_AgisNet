package com.agisnet.data.settings

import java.net.URI
import java.net.URISyntaxException

object BackendUrlPolicy {
    fun resolveBaseUrl(savedUrl: String?, defaultUrl: String, allowEmulatorHttp: Boolean): String =
        listOfNotNull(savedUrl, defaultUrl)
            .asSequence()
            .map { it.trim().trimEnd('/') }
            .firstOrNull { isValid(it, allowEmulatorHttp) }
            .orEmpty()

    fun isValid(value: String, allowEmulatorHttp: Boolean): Boolean {
        val uri = try {
            URI(value.trim())
        } catch (_: URISyntaxException) {
            return false
        } catch (_: IllegalArgumentException) {
            return false
        }

        if (uri.host.isNullOrBlank() ||
            uri.userInfo != null ||
            uri.rawQuery != null ||
            uri.rawFragment != null ||
            uri.path !in listOf("", "/")
        ) {
            return false
        }

        return uri.scheme.equals("https", ignoreCase = true) ||
            (allowEmulatorHttp &&
                uri.scheme.equals("http", ignoreCase = true) &&
                (uri.host.equals("10.0.2.2", ignoreCase = true) ||
                    uri.host.isPrivateIpv4Address()))
    }

    private fun String?.isPrivateIpv4Address(): Boolean {
        val host = this ?: return false
        val octets = host.split('.')
        if (octets.size != 4) return false
        val values = octets.mapNotNull { it.toIntOrNull() }
        if (values.size != 4 || values.any { it !in 0..255 }) return false
        return values[0] == 10 ||
            (values[0] == 172 && values[1] in 16..31) ||
            (values[0] == 192 && values[1] == 168)
    }
}
