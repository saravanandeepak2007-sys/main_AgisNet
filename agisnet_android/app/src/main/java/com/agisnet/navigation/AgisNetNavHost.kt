package com.agisnet.navigation

import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.NavHostController
import androidx.navigation.NavType
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import androidx.navigation.navArgument
import android.net.Uri
import androidx.compose.ui.platform.LocalContext
import com.agisnet.AgisNetApplication
import com.agisnet.AnalysisViewModelFactory
import com.agisnet.ui.analysis.AnalysisScreen
import com.agisnet.ui.analysis.AnalysisViewModel
import com.agisnet.ui.analysis.ConnectionSettingsScreen
import com.agisnet.ui.analysis.OnboardingScreen
import com.agisnet.ui.inbox.InboxScreen
import com.agisnet.ui.inbox.InboxViewModel
import com.agisnet.ui.inbox.InboxViewModelFactory
import com.agisnet.ui.inbox.SavedAnalysisDetailScreen
import com.agisnet.ui.sms.SmsProtectionScreen
import com.agisnet.ui.sms.SmsProtectionViewModel
import com.agisnet.ui.sms.SmsProtectionViewModelFactory

@Composable
fun AgisNetNavHost(
    navController: NavHostController = rememberNavController(),
    notificationRecordId: String? = null,
) {
    val context = LocalContext.current
    val application = context.applicationContext as AgisNetApplication
    val analysisFactory = remember(application) { AnalysisViewModelFactory(application.container) }
    val analysisViewModel: AnalysisViewModel = viewModel(factory = analysisFactory)
    val analysisState by analysisViewModel.state.collectAsStateWithLifecycle()
    val inboxFactory = remember(application) { InboxViewModelFactory(application.container.messageRepository) }

    val notificationRoute = notificationRecordId
        ?.takeIf(String::isNotBlank)
        ?.let { Destination.SAVED_ANALYSIS.route.replace("{recordId}", Uri.encode(it)) }
    LaunchedEffect(notificationRoute) {
        if (notificationRoute != null &&
            navController.currentBackStackEntry?.arguments?.getString("recordId") != notificationRecordId
        ) {
            navController.navigate(notificationRoute) { launchSingleTop = true }
        }
    }

    NavHost(
        navController = navController,
        startDestination = notificationRoute ?: Destination.ONBOARDING.route,
    ) {
        composable(Destination.ONBOARDING.route) {
            OnboardingScreen(onContinue = {
                navController.navigate(Destination.HOME.route) {
                    popUpTo(Destination.ONBOARDING.route) { inclusive = true }
                }
            })
        }
        composable(Destination.HOME.route) {
            AnalysisScreen(
                state = analysisState,
                onMessageChange = analysisViewModel::updateMessage,
                onKindChange = analysisViewModel::updateKind,
                onAnalyze = analysisViewModel::analyze,
                onClearMessage = analysisViewModel::clearMessage,
                onOpenHistory = { navController.navigate(Destination.HISTORY.route) },
                onOpenSmsProtection = { navController.navigate(Destination.SMS_PROTECTION.route) },
                onOpenSettings = { navController.navigate(Destination.SETTINGS.route) },
            )
        }
        composable(Destination.HISTORY.route) {
            val inboxViewModel: InboxViewModel = viewModel(factory = inboxFactory)
            val records by inboxViewModel.records.collectAsStateWithLifecycle()
            InboxScreen(
                records = records,
                onOpenRecord = { recordId ->
                    navController.navigate(Destination.SAVED_ANALYSIS.route.replace("{recordId}", recordId))
                },
                onDeleteRecord = inboxViewModel::deleteRecord,
                onClearAll = inboxViewModel::clearAll,
                onBack = navController::popBackStack,
            )
        }
        composable(
            route = Destination.SAVED_ANALYSIS.route,
            arguments = listOf(navArgument("recordId") { type = NavType.StringType }),
        ) { backStackEntry ->
            val inboxViewModel: InboxViewModel = viewModel(factory = inboxFactory)
            val recordId = backStackEntry.arguments?.getString("recordId").orEmpty()
            val record by inboxViewModel.observeRecord(recordId).collectAsStateWithLifecycle(initialValue = null)
            SavedAnalysisDetailScreen(
                record = record,
                onDelete = {
                    inboxViewModel.deleteRecord(recordId)
                    navController.popBackStack()
                },
                onBack = navController::popBackStack,
            )
        }
        composable(Destination.SETTINGS.route) {
            ConnectionSettingsScreen(
                state = analysisState,
                onSave = analysisViewModel::saveConnectionSettings,
                onClearToken = analysisViewModel::clearToken,
                onClearMessage = analysisViewModel::clearSettingsMessage,
                onBack = navController::popBackStack,
            )
        }
        composable(Destination.SMS_PROTECTION.route) {
            val smsFactory = remember(application) {
                SmsProtectionViewModelFactory(
                    context = context,
                    settingsStore = application.container.smsProtectionSettingsStore,
                    connectionSettingsStore = application.container.settingsStore,
                    tokenStore = application.container.tokenStore,
                )
            }
            val viewModel: SmsProtectionViewModel = viewModel(factory = smsFactory)
            SmsProtectionScreen(
                viewModel = viewModel,
                onOpenSettings = { navController.navigate(Destination.SETTINGS.route) },
                onBack = navController::popBackStack,
            )
        }
    }
}
