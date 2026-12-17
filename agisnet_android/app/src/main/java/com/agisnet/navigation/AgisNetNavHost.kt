package com.agisnet.navigation

import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.NavHostController
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import androidx.compose.runtime.getValue
import androidx.compose.ui.platform.LocalContext
import com.agisnet.AgisNetApplication
import com.agisnet.AnalysisViewModelFactory
import com.agisnet.ui.analysis.AnalysisScreen
import com.agisnet.ui.analysis.AnalysisViewModel
import com.agisnet.ui.analysis.ConnectionSettingsScreen
import com.agisnet.ui.analysis.OnboardingScreen

@Composable
fun AgisNetNavHost(navController: NavHostController = rememberNavController()) {
    val context = LocalContext.current
    val application = context.applicationContext as AgisNetApplication
    val factory = remember(application) { AnalysisViewModelFactory(application.container) }
    val viewModel: AnalysisViewModel = viewModel(factory = factory)
    val state by viewModel.state.collectAsStateWithLifecycle()

    NavHost(navController = navController, startDestination = Destination.ONBOARDING.route) {
        composable(Destination.ONBOARDING.route) {
            OnboardingScreen(onContinue = {
                navController.navigate(Destination.HOME.route) {
                    popUpTo(Destination.ONBOARDING.route) { inclusive = true }
                }
            })
        }
        composable(Destination.HOME.route) {
            AnalysisScreen(
                state = state,
                onMessageChange = viewModel::updateMessage,
                onKindChange = viewModel::updateKind,
                onAnalyze = viewModel::analyze,
                onOpenSettings = { navController.navigate(Destination.SETTINGS.route) },
            )
        }
        composable(Destination.SETTINGS.route) {
            ConnectionSettingsScreen(
                state = state,
                onSave = viewModel::saveConnectionSettings,
                onClearToken = viewModel::clearToken,
                onClearMessage = viewModel::clearSettingsMessage,
                onBack = navController::popBackStack,
            )
        }
    }
}
