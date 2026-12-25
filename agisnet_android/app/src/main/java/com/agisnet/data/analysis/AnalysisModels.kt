package com.agisnet.data.analysis

enum class MessageSource {
    MANUAL,
    SHARE,
    SMS,
}

enum class AnalysisStatus {
    PENDING,
    COMPLETED,
    FAILED,
}

enum class MessageCategory {
    NORMAL,
    SUSPICIOUS,
    THREAT,
    UNCERTAIN,
    UNKNOWN,
}
