"""Labelled-dataset format and strict loader.

One JSON object per line (JSONL), UTF-8. Two ways to describe an example (they may be combined, see below):

  engine inputs  {"id","label","has_url","signals":[...],"statuses":[...]}      <- no message text at all (preferred: privacy)
  message text   {"id","label","text","kind"?,"sender"?, "signals"?, "statuses"?}  <- rules are run locally on the text

``signals`` / ``statuses`` use the Step 2 contracts. In text mode they may carry RECORDED threat-intelligence answers only
(never MESSAGE_RULES, which is computed here). ``label`` is "malicious" or "benign". ``split`` is optional: "dev" or "test".

The loader never echoes values: an error names a line number and a field, nothing else.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import List, Literal, Optional, Tuple

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from ..contracts import ProviderStatus, RiskCategory, Signal, SignalSource

MAX_FILE_BYTES = 50 * 1024 * 1024
MAX_LINE_CHARS = 20_000
MAX_EXAMPLES = 200_000
_ID = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")


class DatasetError(ValueError):
    """Never contains example content: only a line number and a field or reason code."""


class LabelledExample(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    id: str
    label: Literal["malicious", "benign"]
    category: Optional[RiskCategory] = Field(default=None, description="For malicious examples: the true scam category, if known")
    split: Optional[Literal["dev", "test"]] = None
    has_url: Optional[bool] = None
    signals: Tuple[Signal, ...] = ()
    statuses: Tuple[ProviderStatus, ...] = ()
    text: Optional[str] = Field(default=None, max_length=5000, repr=False)
    kind: Literal["sms", "email", "text"] = "sms"
    sender: Optional[str] = Field(default=None, max_length=64, repr=False)

    @model_validator(mode="after")
    def _check(self) -> "LabelledExample":
        if not _ID.match(self.id):
            raise ValueError("id")
        if self.category is not None and self.label != "malicious":
            raise ValueError("category")
        if self.text is None:
            if self.has_url is None or not self.statuses:
                raise ValueError("engine_inputs")                      # without text, the engine inputs must be complete
            if self.sender is not None:
                raise ValueError("sender")
        else:
            if self.has_url is not None:
                raise ValueError("has_url")                            # derived from the text
            if any(s.source == SignalSource.MESSAGE_RULES for s in self.signals) or any(
                    s.provider == SignalSource.MESSAGE_RULES for s in self.statuses):
                raise ValueError("message_rules")                      # computed locally from the text
        return self

    def __repr__(self) -> str:
        return f"LabelledExample(id={self.id!r}, label={self.label!r}, mode={'text' if self.text is not None else 'engine_inputs'})"

    __str__ = __repr__


def load_dataset(path) -> Tuple[List[LabelledExample], str]:
    """Return (examples, sha256 of the file). Raises DatasetError with a line number and field only."""
    p = Path(path)
    if not p.is_file():
        raise DatasetError("dataset file not found")
    if p.stat().st_size > MAX_FILE_BYTES:
        raise DatasetError("dataset file too large")
    raw = p.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise DatasetError("file is not valid UTF-8") from None
    examples: List[LabelledExample] = []
    seen = set()
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        if len(line) > MAX_LINE_CHARS:
            raise DatasetError(f"line {n}: too long")
        try:
            obj = json.loads(line)
        except ValueError:
            raise DatasetError(f"line {n}: not valid JSON") from None
        if not isinstance(obj, dict):
            raise DatasetError(f"line {n}: not an object")
        try:
            ex = LabelledExample.model_validate(obj)
        except ValidationError as e:
            fields = sorted({str(err["loc"][0]) if err["loc"] else "body" for err in e.errors()})
            raise DatasetError(f"line {n}: invalid field(s) {', '.join(fields)}") from None
        if ex.id in seen:
            raise DatasetError(f"line {n}: duplicate id")
        seen.add(ex.id)
        examples.append(ex)
        if len(examples) > MAX_EXAMPLES:
            raise DatasetError("too many examples")
    if not examples:
        raise DatasetError("dataset is empty")
    return examples, digest
