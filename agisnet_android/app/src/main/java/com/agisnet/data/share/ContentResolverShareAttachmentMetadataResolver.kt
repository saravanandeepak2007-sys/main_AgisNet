package com.agisnet.data.share

import android.content.ContentResolver
import android.content.Context
import android.provider.OpenableColumns
import androidx.core.net.toUri

/**
 * Metadata-only inspection for shared attachment URIs.
 *
 * This resolver deliberately NEVER opens streams and NEVER reads attachment bytes.
 * Metadata failures are reported safely; callers must not treat metadata access as
 * proof that stream read permission exists.
 */
class ContentResolverShareAttachmentMetadataResolver(
    private val contentResolver: ContentResolver,
) : ShareAttachmentMetadataResolver {
    constructor(context: Context) : this(context.contentResolver)

    override fun inspect(uri: String): ShareAttachmentMetadata {
        val parsed = runCatching { uri.toUri() }.getOrNull()
            ?: return ShareAttachmentMetadata(null, null, false)
        if (!parsed.scheme.equals("content", ignoreCase = true)) {
            return ShareAttachmentMetadata(null, null, false)
        }

        val mimeType = try {
            contentResolver.getType(parsed)
        } catch (_: Exception) {
            null
        }

        val displayName = try {
            contentResolver.query(
                parsed,
                arrayOf(OpenableColumns.DISPLAY_NAME),
                null,
                null,
                null,
            )?.use { cursor ->
                val columnIndex = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (columnIndex >= 0 && cursor.moveToFirst()) cursor.getString(columnIndex) else null
            }
        } catch (_: Exception) {
            null
        }

        // Metadata access is not a permission/readability guarantee.
        return ShareAttachmentMetadata(
            mimeType = mimeType?.trim()?.take(120),
            displayName = displayName?.trim()?.take(120),
            metadataReadable = mimeType != null || displayName != null,
        )
    }
}
