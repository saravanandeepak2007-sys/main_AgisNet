package com.agisnet.data.offline

import com.agisnet.data.analysis.FailureKind
import com.agisnet.data.connectivity.ConnectivityState

object OfflineAnalysisPolicy {
    fun shouldUseOfflineLocalRules(connectivity: ConnectivityState): Boolean =
        connectivity == ConnectivityState.OFFLINE

    fun shouldFallbackToLocalRules(kind: FailureKind): Boolean =
        kind == FailureKind.NETWORK_FAILURE || kind == FailureKind.SERVER_UNAVAILABLE
}
