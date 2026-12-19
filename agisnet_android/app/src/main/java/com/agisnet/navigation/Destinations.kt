package com.agisnet.navigation

enum class Destination(val route: String) {
    ONBOARDING("onboarding"),
    HOME("home"),
    MESSAGE_ANALYZER("message-analyzer"),
    URL_ANALYZER("url-analyzer"),
    RESULTS("results"),
    HISTORY("history"),
    SAVED_ANALYSIS("saved-analysis/{recordId}"),
    SETTINGS("settings"),
    SMS_PROTECTION("sms-protection"),
    ABOUT("about"),
}

