package com.agisnet.navigation

import androidx.compose.foundation.layout.padding
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.core.content.edit
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.NavHostController
import androidx.navigation.NavType
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import androidx.navigation.navArgument
import android.net.Uri
import android.content.Context
import androidx.compose.ui.platform.LocalContext
import com.agisnet.AgisNetApplication
import com.agisnet.AnalysisViewModelFactory
import com.agisnet.ui.analysis.AnalysisScreen
import com.agisnet.ui.analysis.AnalysisViewModel
import com.agisnet.ui.analysis.ConnectionSettingsScreen
import com.agisnet.ui.analysis.OnboardingScreen
import com.agisnet.ui.components.AgisAppShell
import com.agisnet.ui.components.GlowTone
import com.agisnet.ui.home.HomeDashboardScreen
import com.agisnet.ui.inbox.InboxScreen
import com.agisnet.ui.inbox.InboxViewModel
import com.agisnet.ui.inbox.InboxViewModelFactory
import com.agisnet.ui.inbox.SavedAnalysisDetailScreen
import com.agisnet.ui.sms.SmsProtectionScreen
import com.agisnet.ui.sms.SmsProtectionViewModel
import com.agisnet.ui.sms.SmsProtectionViewModelFactory
import com.agisnet.ui.sms.SmsProtectionStatusResolver
import com.agisnet.ui.qr.QrShieldScreen
import com.agisnet.ui.email.GmailProtectionRoute
import com.agisnet.ui.about.AboutScreen

@OptIn(ExperimentalMaterial3Api::class)
@Composable
@androidx.camera.core.ExperimentalGetImage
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
    val inboxViewModel: InboxViewModel = viewModel(factory = inboxFactory)
    val records by inboxViewModel.records.collectAsStateWithLifecycle()
    val qrRecords by application.container.qrScanHistoryRepository.observeRecent()
        .collectAsStateWithLifecycle(initialValue = emptyList())

    val smsFactory = remember(application) {
        SmsProtectionViewModelFactory(
            application = application,
            settingsStore = application.container.smsProtectionSettingsStore,
            connectionSettingsStore = application.container.settingsStore,
            tokenStore = application.container.tokenStore,
            connectivityObserver = application.container.connectivityObserver,
        )
    }
    val smsViewModel: SmsProtectionViewModel = viewModel(factory = smsFactory)
    val smsState by smsViewModel.state.collectAsStateWithLifecycle()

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

    val backStackEntry by navController.currentBackStackEntryAsState()
    val currentRoute = backStackEntry?.destination?.route
    val shellRoutes = setOf(
        Destination.HOME.route,
        Destination.MESSAGE_ANALYZER.route,
        Destination.URL_ANALYZER.route,
        Destination.RESULTS.route,
        Destination.SMS_PROTECTION.route,
        Destination.QR_SHIELD.route,
        Destination.GMAIL_PROTECTION.route,
        Destination.HISTORY.route,
        Destination.SETTINGS.route,
        Destination.ABOUT.route,
    )

    val navTo: (Destination) -> Unit = { destination ->
        if (currentRoute != destination.route) {
            navController.navigate(destination.route) {
                popUpTo(Destination.HOME.route) { saveState = true }
                launchSingleTop = true
                restoreState = true
            }
        }
    }

    val content: @Composable () -> Unit = {
        NavHost(
            navController = navController,
            startDestination = if (
                context.getSharedPreferences("agisnet_ui_preferences", Context.MODE_PRIVATE)
                    .getBoolean("onboarding_complete", false)
            ) Destination.HOME.route else Destination.ONBOARDING.route,
        ) {
            composable(Destination.ONBOARDING.route) {
                OnboardingScreen(onContinue = {
                    context.getSharedPreferences("agisnet_ui_preferences", Context.MODE_PRIVATE).edit {
                        putBoolean("onboarding_complete", true)
                    }
                    navController.navigate(Destination.HOME.route) {
                        popUpTo(Destination.ONBOARDING.route) { inclusive = true }
                    }
                })
            }
            composable(Destination.HOME.route) {
                HomeDashboardScreen(
                    analysisState = analysisState,
                    smsState = smsState,
                    recentRecords = records,
                    recentQrRecords = qrRecords,
                    onOpenManualCheck = { navTo(Destination.MESSAGE_ANALYZER) },
                    onOpenSmsProtection = { navTo(Destination.SMS_PROTECTION) },
                    onOpenQrShield = { navTo(Destination.QR_SHIELD) },
                    onOpenEmailProtection = { navTo(Destination.GMAIL_PROTECTION) },
                    onOpenHistory = { navTo(Destination.HISTORY) },
                    onOpenSettings = { navTo(Destination.SETTINGS) },
                    onOpenRecord = { recordId ->
                        navController.navigate(Destination.SAVED_ANALYSIS.route.replace("{recordId}", Uri.encode(recordId)))
                    },
                )
            }
            composable(Destination.MESSAGE_ANALYZER.route) {
                val smsLabel = when (smsState.status.name) {
                    "ACTIVE" -> "Active"
                    "ACTIVE_LOCAL_OFFLINE" -> "Active offline"
                    "OFF" -> "Off"
                    "NOTIFICATIONS_REQUIRED" -> "Alerts limited"
                    else -> "Setup needed"
                }
                val smsTone = when (smsState.status.name) {
                    "ACTIVE", "ACTIVE_LOCAL_OFFLINE" -> GlowTone.SAFE
                    "OFF" -> GlowTone.WARNING
                    else -> GlowTone.WARNING
                }
                val toggleLabel = if (smsState.enabled) "Turn off" else "Turn on"
                AnalysisScreen(
                    state = analysisState,
                    onMessageChange = analysisViewModel::updateMessage,
                    onKindChange = analysisViewModel::updateKind,
                    onAnalyze = analysisViewModel::analyze,
                    onClearMessage = analysisViewModel::clearMessage,
                    onOpenHistory = { navTo(Destination.HISTORY) },
                    onOpenSavedResult = { recordId ->
                        navController.navigate(Destination.SAVED_ANALYSIS.route.replace("{recordId}", Uri.encode(recordId)))
                    },
                    onOpenSmsProtection = { navTo(Destination.SMS_PROTECTION) },
                    onOpenQrShield = { navTo(Destination.QR_SHIELD) },
                    onOpenEmailProtection = { navTo(Destination.GMAIL_PROTECTION) },
                    onOpenSettings = { navTo(Destination.SETTINGS) },
                    smsStatusLabel = smsLabel,
                    smsStatusTone = smsTone,
                    smsStatusMessage = SmsProtectionStatusResolver.message(smsState.status),
                    onToggleSmsProtection = {
                        if (smsState.enabled) smsViewModel.setEnabled(false) else navTo(Destination.SMS_PROTECTION)
                    },
                    smsToggleLabel = toggleLabel,
                )
            }
            composable(Destination.URL_ANALYZER.route) {
                LegacyDestinationRedirect(Destination.URL_ANALYZER, navController)
            }
            composable(Destination.RESULTS.route) {
                LegacyDestinationRedirect(Destination.RESULTS, navController)
            }
            composable(Destination.HISTORY.route) {
                InboxScreen(
                    records = records,
                    onOpenRecord = { recordId ->
                        navController.navigate(Destination.SAVED_ANALYSIS.route.replace("{recordId}", Uri.encode(recordId)))
                    },
                    onDeleteRecord = inboxViewModel::deleteRecord,
                    onClearAll = inboxViewModel::clearAll,
                    onBack = { navTo(Destination.HOME) },
                )
            }
            composable(
                route = Destination.SAVED_ANALYSIS.route,
                arguments = listOf(navArgument("recordId") { type = NavType.StringType }),
            ) { entry ->
                val recordId = entry.arguments?.getString("recordId").orEmpty()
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
                    onBack = { navTo(Destination.HOME) },
                    smsProtectionEnabled = smsState.enabled,
                    smsProtectionStatus = SmsProtectionStatusResolver.message(smsState.status),
                    onOpenSmsProtection = { navTo(Destination.SMS_PROTECTION) },
                    onOpenAbout = { navTo(Destination.ABOUT) },
                )
            }
            composable(Destination.ABOUT.route) {
                AboutScreen(onBack = { navController.popBackStack() })
            }
            composable(Destination.SMS_PROTECTION.route) {
                SmsProtectionScreen(
                    viewModel = smsViewModel,
                    onOpenSettings = { navTo(Destination.SETTINGS) },
                    onBack = { navTo(Destination.HOME) },
                )
            }
            composable(Destination.QR_SHIELD.route) {
                QrShieldScreen(
                    historyRepository = application.container.qrScanHistoryRepository,
                    threatLookup = application.container.qrThreatLookup,
                    onBack = { navTo(Destination.HOME) },
                )
            }
            composable(Destination.GMAIL_PROTECTION.route) {
                GmailProtectionRoute(
                    onBack = { navTo(Destination.HOME) },
                    onOpenSettings = { navTo(Destination.SETTINGS) },
                )
            }
        }
    }

    if (currentRoute in shellRoutes) {
        val connectionLabel = when {
            !analysisState.connectivityKnown -> "Checking network"
            analysisState.isOnline -> "Network available"
            else -> "Offline"
        }
        AgisAppShell(currentRoute = currentRoute, onNavigate = navTo, connectionLabel = connectionLabel) { content() }
    } else {
        content()
    }
}

@Composable
internal fun LegacyDestinationRedirect(destination: Destination, navController: NavHostController) {
    val target = legacyDestinationTarget(destination) ?: return
    LaunchedEffect(destination, navController) {
        navController.navigate(target.route) {
            popUpTo(destination.route) { inclusive = true }
            launchSingleTop = true
        }
    }
}
