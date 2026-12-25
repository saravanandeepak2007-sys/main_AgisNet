package com.agisnet.ui.email

import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.isToggleable
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test

class GmailConsentTest {
    @get:Rule val compose = createComposeRule()

    @Test fun connectRequiresExplicitConsent() {
        var requests = 0
        compose.setContent {
            GmailProtectionScreen(
                state = GmailProtectionState(online = true, connectivityKnown = true),
                onRefresh = {}, onConnect = { requests++ }, onFullContentConsentChanged = { _, _ -> },
                onCloudAiConsentChanged = { _, _ -> }, onExternalUrlConsentChanged = { _, _ -> },
                onSync = {}, onLoadMoreMessages = {}, onAnalyzeMessage = { _, _ -> },
                onDisconnect = {}, onOpenSettings = {},
            )
        }
        compose.onNodeWithText("Connect Gmail").assertIsNotEnabled()
        compose.onNode(isToggleable()).performClick()
        compose.onNodeWithText("Connect Gmail").assertIsEnabled().performClick()
        compose.runOnIdle { assertEquals(1, requests) }
    }
}
