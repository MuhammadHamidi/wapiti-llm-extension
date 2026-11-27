"""Framework-independent contracts for optional LLM payload generation."""

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class AttackType(StrEnum):
    SQLI = "sqli"
    XSS = "xss"
    XXE = "xxe"
    SSRF = "ssrf"


class SqlTechnique(StrEnum):
    ERROR = "error"
    BOOLEAN = "boolean"


class PayloadProvenance(StrEnum):
    NATIVE = "native"
    LLM = "llm"


@dataclass(frozen=True)
class SanitizedRequestContext:
    method: str
    path: str
    parameter_name: str
    parameter_location: str
    value_type: str
    value_preview: str
    content_type: str
    attack_type: AttackType


@dataclass(frozen=True)
class ReflectionContext:
    context_type: str
    tag: str = ""
    attribute: str = ""
    quote: str = ""
    executable: bool = False


@dataclass(frozen=True)
class PayloadCandidate:
    payload: str
    attack_type: AttackType
    provenance: PayloadProvenance = PayloadProvenance.LLM
    metadata: dict[str, Any] = field(default_factory=dict)
    rationale: str = ""


@dataclass(frozen=True)
class ValidationResult:
    candidate: PayloadCandidate | None
    accepted: bool
    reason: str


@dataclass(frozen=True)
class GenerationResult:
    candidates: tuple[PayloadCandidate, ...] = ()
    generated_count: int = 0
    rejected_count: int = 0
    duplicate_count: int = 0
    failure_reason: str | None = None
