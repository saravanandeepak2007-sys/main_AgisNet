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
    QR_SHIELD("qr-shield"),
    GMAIL_PROTECTION("gmail-protection"),
    ABOUT("about"),
}

/** Kept so callers using the original route names land on the closest current feature. */
internal fun legacyDestinationTarget(destination: Destination): Destination? = when (destination) {
    Destination.URL_ANALYZER -> Destination.QR_SHIELD
    Destination.RESULTS -> Destination.MESSAGE_ANALYZER
    else -> null
}
