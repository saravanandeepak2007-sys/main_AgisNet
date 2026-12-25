package com.agisnet

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.agisnet.data.share.ContentResolverShareAttachmentMetadataResolver
import com.agisnet.data.share.ShareIntentHandler
import com.agisnet.ui.share.ShareAnalysisScreen
import com.agisnet.ui.share.ShareAnalysisViewModel
import com.agisnet.ui.share.ShareAnalysisViewModelFactory
import com.agisnet.ui.theme.AgisNetTheme
import androidx.compose.runtime.getValue

class ShareAnalyzeActivity : ComponentActivity() {
    private val viewModel: ShareAnalysisViewModel by viewModels {
        val app = application as AgisNetApplication
        ShareAnalysisViewModelFactory(
            analysisRunner = app.container.analysisRepository,
            messageRepository = app.container.messageRepository,
            settingsStore = app.container.settingsStore,
            connectivityObserver = app.container.connectivityObserver,
            offlineEngine = app.container.offlineEngine,
        )
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        handleIntent(intent)
        setContent {
            AgisNetTheme {
                val state by viewModel.state.collectAsStateWithLifecycle()
                ShareAnalysisScreen(
                    state = state,
                    onAnalyze = viewModel::analyze,
                    onClear = viewModel::clear,
                    onClose = {
                        viewModel.clear()
                        finish()
                    },
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIntent(intent)
    }

    private fun handleIntent(intent: Intent?) {
        if (intent == null || !ShareIntentHandler.canHandle(intent)) return
        // No broad MIME widening: the manifest still only accepts text/plain.
        // Any attachment metadata present is classified without opening streams.
        viewModel.handleIncomingIntent(
            intent,
            ContentResolverShareAttachmentMetadataResolver(this),
        )
    }
}
