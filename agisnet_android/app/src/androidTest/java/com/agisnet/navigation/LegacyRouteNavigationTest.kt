package com.agisnet.navigation

import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Rule
import org.junit.Test

class LegacyRouteNavigationTest {
    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun urlAnalyzerRedirectsToQrAndReplacesLegacyBackStackEntry() {
        assertLegacyRedirect(Destination.URL_ANALYZER, Destination.QR_SHIELD)
    }

    @Test
    fun resultsRedirectsToMessageAnalyzerAndReplacesLegacyBackStackEntry() {
        assertLegacyRedirect(Destination.RESULTS, Destination.MESSAGE_ANALYZER)
    }

    private fun assertLegacyRedirect(from: Destination, to: Destination) {
        lateinit var navController: androidx.navigation.NavHostController
        composeRule.setContent {
            navController = rememberNavController()
            NavHost(navController = navController, startDestination = from.route) {
                composable(from.route) { LegacyDestinationRedirect(from, navController) }
                composable(to.route) { RouteMarker(to) }
            }
        }
        composeRule.waitUntil(timeoutMillis = 5_000) { navController.currentDestination?.route == to.route }
        composeRule.runOnIdle {
            assertEquals(to.route, navController.currentDestination?.route)
            assertFalse(navController.popBackStack())
        }
    }

    @Composable
    private fun RouteMarker(destination: Destination) {
        Text(destination.route)
    }
}
