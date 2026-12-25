package com.agisnet.data.connectivity

import org.junit.Assert.assertEquals
import org.junit.Test

class ConnectivityObserverTest {
    @Test
    fun `validated internet capability is online`() {
        assertEquals(
            ConnectivityState.ONLINE,
            classifyConnectivityState(
                hasActiveNetwork = true,
                hasInternetCapability = true,
                isValidated = true,
            ),
        )
    }

    @Test
    fun `no active network is offline`() {
        assertEquals(
            ConnectivityState.OFFLINE,
            classifyConnectivityState(
                hasActiveNetwork = false,
                hasInternetCapability = null,
                isValidated = null,
            ),
        )
    }

    @Test
    fun `missing capabilities are unknown`() {
        assertEquals(
            ConnectivityState.UNKNOWN,
            classifyConnectivityState(
                hasActiveNetwork = true,
                hasInternetCapability = null,
                isValidated = null,
            ),
        )
    }

    @Test
    fun `internet without validation is unknown`() {
        assertEquals(
            ConnectivityState.UNKNOWN,
            classifyConnectivityState(
                hasActiveNetwork = true,
                hasInternetCapability = true,
                isValidated = false,
            ),
        )
    }

    @Test
    fun `active network without internet capability is offline`() {
        assertEquals(
            ConnectivityState.OFFLINE,
            classifyConnectivityState(
                hasActiveNetwork = true,
                hasInternetCapability = false,
                isValidated = false,
            ),
        )
    }
}
