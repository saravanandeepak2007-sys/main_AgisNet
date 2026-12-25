package com.agisnet.data.connectivity

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.flow.distinctUntilChanged

enum class ConnectivityState {
    ONLINE,
    OFFLINE,
    UNKNOWN,
}

interface ConnectivitySource {
    fun observe(): Flow<ConnectivityState>

    @Deprecated("Use connectivityState() to distinguish UNKNOWN from OFFLINE.")
    fun isOnlineNow(): Boolean = connectivityState() == ConnectivityState.ONLINE

    fun connectivityState(): ConnectivityState
}

class ConnectivityObserver(context: Context) : ConnectivitySource {
    private val connectivityManager =
        context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

    @OptIn(ExperimentalCoroutinesApi::class)
    override fun observe(): Flow<ConnectivityState> = callbackFlow {
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                trySend(stateFor(network))
            }

            override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
                trySend(
                    classifyConnectivityState(
                        hasActiveNetwork = true,
                        hasInternetCapability = capabilities.hasCapability(
                            NetworkCapabilities.NET_CAPABILITY_INTERNET,
                        ),
                        isValidated = capabilities.hasCapability(
                            NetworkCapabilities.NET_CAPABILITY_VALIDATED,
                        ),
                    ),
                )
            }

            override fun onLost(network: Network) {
                trySend(connectivityState())
            }
        }

        connectivityManager.registerDefaultNetworkCallback(callback)
        trySend(connectivityState())
        awaitClose {
            connectivityManager.unregisterNetworkCallback(callback)
        }
    }.distinctUntilChanged()

    private fun stateFor(network: Network): ConnectivityState {
        val capabilities = connectivityManager.getNetworkCapabilities(network) ?: return ConnectivityState.UNKNOWN
        return classifyConnectivityState(
            hasActiveNetwork = true,
            hasInternetCapability = capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET),
            isValidated = capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
        )
    }

    override fun connectivityState(): ConnectivityState {
        val network = connectivityManager.activeNetwork ?: return ConnectivityState.OFFLINE
        val capabilities = connectivityManager.getNetworkCapabilities(network) ?: return ConnectivityState.UNKNOWN
        return classifyConnectivityState(
            hasActiveNetwork = true,
            hasInternetCapability = capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET),
            isValidated = capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
        )
    }
}

internal fun classifyConnectivityState(
    hasActiveNetwork: Boolean,
    hasInternetCapability: Boolean?,
    isValidated: Boolean?,
): ConnectivityState = when {
    !hasActiveNetwork -> ConnectivityState.OFFLINE
    hasInternetCapability == null || isValidated == null -> ConnectivityState.UNKNOWN
    !hasInternetCapability -> ConnectivityState.OFFLINE
    isValidated -> ConnectivityState.ONLINE
    else -> ConnectivityState.UNKNOWN
}
