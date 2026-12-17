"""Message-rule analyzer (Step 6): local, no network, no ML, never logs or stores message text."""
from .analyzer import MessageRuleAnalyzer
from .models import MessageAnalysis, RuleConfig

__all__ = ["MessageRuleAnalyzer", "MessageAnalysis", "RuleConfig"]
