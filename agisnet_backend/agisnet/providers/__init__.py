"""Provider layer. Step 4: optional URL ML provider (structure only). Step 5: threat-intel clients + resilience."""
from .base import ClientConfig, ProviderOutcome, ThreatIntelClient
from .clients import SafeBrowsingClient, UrlhausClient, UrlscanClient, UrlscanConfig, VirusTotalClient, VirusTotalConfig, WebRiskClient
from .runner import ThreatIntelRunner, UrlIntelOutcome, build_clients, merge_outcomes
from .gemini import GeminiClient
from .transport import HttpRequest, HttpResponse, Transport, TransportError, TransportTimeout, UrllibTransport
from .url_ml import UrlMlConfig, UrlMlOutcome, UrlMlProvider, UrlMlState, resolve_model_dir

__all__ = [
    "ClientConfig", "ProviderOutcome", "ThreatIntelClient", "WebRiskClient", "SafeBrowsingClient", "VirusTotalClient", "VirusTotalConfig",
    "UrlhausClient", "UrlscanClient", "UrlscanConfig", "ThreatIntelRunner", "UrlIntelOutcome", "build_clients",
    "merge_outcomes", "HttpRequest", "HttpResponse", "Transport", "TransportError", "TransportTimeout", "UrllibTransport",
    "GeminiClient",
    "UrlMlConfig", "UrlMlOutcome", "UrlMlProvider", "UrlMlState", "resolve_model_dir",
]
