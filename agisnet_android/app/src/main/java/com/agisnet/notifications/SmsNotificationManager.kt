package com.agisnet.notifications

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import com.agisnet.MainActivity
import com.agisnet.data.analysis.AnalysisStatus
import com.agisnet.data.analysis.MessageCategory
import com.agisnet.data.local.AnalyzedMessageEntity

object SmsNotificationManager {
    const val CHANNEL_ID = "agisnet_sms_alerts"
    const val EXTRA_RECORD_ID = "com.agisnet.extra.SMS_RECORD_ID"

    fun createChannel(context: Context) {
        val channel = NotificationChannel(
            CHANNEL_ID,
            "SMS risk alerts",
            NotificationManager.IMPORTANCE_DEFAULT,
        ).apply {
            description = "Alerts when a received SMS is classified as suspicious or high risk."
            lockscreenVisibility = NotificationCompat.VISIBILITY_PRIVATE
        }
        context.getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
    }

    fun notifyForCompletedMessage(context: Context, record: AnalyzedMessageEntity) {
        val notificationsAllowed = Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
            ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
        if (!SmsNotificationPolicy.shouldNotify(record.status, record.category, notificationsAllowed)) return
        if (!NotificationManagerCompat.from(context).areNotificationsEnabled()) return

        val (title, notificationId) = when (record.category) {
            MessageCategory.SUSPICIOUS -> "Suspicious message detected" to record.id.hashCode()
            MessageCategory.THREAT -> "High-risk message detected" to record.id.hashCode()
            else -> return
        }
        val intent = Intent(context, MainActivity::class.java)
            .putExtra(EXTRA_RECORD_ID, record.id)
            .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        val pendingIntent = PendingIntent.getActivity(
            context,
            notificationId,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val publicVersion = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .setContentTitle("AgisNet")
            .setContentText("Open the app to review a message.")
            .build()

        val notification = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .setContentTitle(title)
            .setContentText("Tap to review the message in AgisNet.")
            .setContentIntent(pendingIntent)
            .setAutoCancel(true)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPublicVersion(publicVersion)
            .setCategory(NotificationCompat.CATEGORY_MESSAGE)
            .build()
        NotificationManagerCompat.from(context).notify(notificationId, notification)
    }
}
