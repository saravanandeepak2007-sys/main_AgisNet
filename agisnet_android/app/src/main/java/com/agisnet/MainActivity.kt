package com.agisnet

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import com.agisnet.navigation.AgisNetNavHost
import com.agisnet.ui.theme.AgisNetTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            AgisNetTheme {
                AgisNetNavHost()
            }
        }
    }
}

