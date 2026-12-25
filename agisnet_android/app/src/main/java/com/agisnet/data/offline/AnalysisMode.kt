package com.agisnet.data.offline

enum class AnalysisMode(val storageValue: String) {
    ONLINE_CLOUD("ONLINE_CLOUD"),
    OFFLINE_LOCAL_RULES("OFFLINE_LOCAL_RULES");

    companion object {
        fun fromStorage(value: String?): AnalysisMode = entries.firstOrNull { it.storageValue == value } ?: ONLINE_CLOUD
    }
}
