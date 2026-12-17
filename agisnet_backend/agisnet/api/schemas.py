"""Request schema. The RESPONSE of the analysis endpoint is the Step 2 ``AnalysisResult`` contract, unchanged."""
from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

ALLOWED_FIELDS = ("text", "kind", "sender")


class AnalyzeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    text: str = Field(min_length=1, max_length=20_000, description="The message to check. Never stored or logged.")
    kind: Literal["sms", "email", "text"] = "sms"
    sender: Optional[str] = Field(default=None, max_length=64, description="Optional sender id/number; used in memory only")
