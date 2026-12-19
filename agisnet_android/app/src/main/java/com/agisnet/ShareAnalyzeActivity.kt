package com.agisnet

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.agisnet.data.share.ShareIntentHandler
import com.agisnet.ui.share.ShareAnalysisScreen
import com.agisnet.ui.share.ShareAnalysisViewModel
import com.agisnet.ui.share.ShareAnalysisViewModelFactory
import com.agisnet.ui.theme.AgisNetTheme
import androidx.compose.runtime.getValue

class ShareAnalyzeActivity : ComponentActivity() {
    private val viewModel: ShareAnalysisViewModel by viewModels {
        val app = application as AgisNetApplication
        ShareAnalysisViewModelFactory(app.container.analysisRepository, app.container.messageRepository, app.container.settingsStore)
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
                    onClose = { finish() },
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
        if (intent.type != null && !intent.type!!.lowercase().startsWith("text/")) {
            // Unsupported MIME type; UI remains in safe empty/error state.
            viewModel.handleUnsupportedIntent()
            return
        }
        viewModel.handleIncomingIntent(intent)
    }
}
