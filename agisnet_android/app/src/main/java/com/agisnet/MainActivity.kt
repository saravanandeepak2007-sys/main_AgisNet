package com.agisnet

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.compose.runtime.getValue
import com.agisnet.navigation.AgisNetNavHost
import com.agisnet.ui.theme.AgisNetTheme
import com.agisnet.notifications.SmsNotificationManager
import kotlinx.coroutines.flow.MutableStateFlow

class MainActivity : ComponentActivity() {
    private val notificationRecordId = MutableStateFlow<String?>(null)

    @androidx.camera.core.ExperimentalGetImage
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        notificationRecordId.value = intent.getStringExtra(SmsNotificationManager.EXTRA_RECORD_ID)
        enableEdgeToEdge()
        setContent {
            AgisNetTheme {
                val recordId by notificationRecordId.collectAsStateWithLifecycle()
                AgisNetNavHost(notificationRecordId = recordId)
            }
        }
    }

    override fun onNewIntent(intent: android.content.Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        notificationRecordId.value = intent.getStringExtra(SmsNotificationManager.EXTRA_RECORD_ID)
    }
}

