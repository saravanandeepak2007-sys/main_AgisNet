package com.agisnet.ui.share

import com.agisnet.data.api.AnalysisResponseDto
import com.agisnet.data.offline.AnalysisMode
import com.agisnet.data.offline.OfflineIndicator
import com.agisnet.data.share.SharedContentItem
import com.agisnet.data.share.SharedItemCategory
import com.agisnet.data.share.SharedItemStatus

enum class SharePreviewStatus {
    NONE,
    SUPPORTED,
    UNSUPPORTED,
    REJECTED,
}

data class ShareUiState(
    val text: String = "",
    val subject: String? = null,
    val urls: List<String> = emptyList(),
    val sourceLabel: String = "text",
    val sourceApp: String? = null,
    val entryPoint: String = "share",
    val receivedAtMillis: Long? = null,
    val isAnalyzing: Boolean = false,
    val result: AnalysisResponseDto? = null,
    val error: String? = null,
    val savedRecordId: String? = null,
    val canAnalyze: Boolean = false,
    val previewStatus: SharePreviewStatus = SharePreviewStatus.NONE,
    val previewMessage: String? = null,
    val items: List<SharedContentItem> = emptyList(),
    val analysisMode: AnalysisMode = AnalysisMode.ONLINE_CLOUD,
    val isOnline: Boolean = false,
    val offlineSummary: String? = null,
    val offlineIndicators: List<OfflineIndicator> = emptyList(),
    val offlineCategoryLabel: String? = null,
) {
    val contentLength: Int get() = text.length
    val attachmentCount: Int get() = items.count { it.category != SharedItemCategory.TEXT }
    val unsupportedItemCount: Int get() = items.count { it.status == SharedItemStatus.UNSUPPORTED }
    val rejectedItemCount: Int get() = items.count { it.status == SharedItemStatus.REJECTED }
}
