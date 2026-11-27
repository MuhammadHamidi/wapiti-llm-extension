"""Validation of bounded provider output before Wapiti integration."""

import json
from collections.abc import Iterable, Mapping
from typing import Any

from wapitiCore.llm.configuration import LlmConfiguration
from wapitiCore.llm.contracts import AttackType, PayloadCandidate, PayloadProvenance, ValidationResult


_VALID_SQL_MODES = {"error", "boolean"}


def parse_provider_output(raw: str, max_size: int) -> list[Mapping[str, Any]]:
    if not isinstance(raw, str) or not raw:
        raise ValueError("empty_provider_content")
    if len(raw.encode("utf-8")) > max_size:
        raise ValueError("response_too_large")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as error:
        raise ValueError("invalid_json") from error
    if isinstance(parsed, dict):
        parsed = parsed.get("candidates")
    if not isinstance(parsed, list):
        raise ValueError("candidates_must_be_array")
    if not all(isinstance(item, dict) for item in parsed):
        raise ValueError("candidate_must_be_object")
    return parsed


def validate_candidate(
    item: Mapping[str, Any],
    attack_type: AttackType,
    configuration: LlmConfiguration,
) -> ValidationResult:
    payload = item.get("payload")
    declared_type = item.get("attack_type")
    if declared_type != attack_type.value:
        return ValidationResult(None, False, "attack_type_mismatch")
    if not isinstance(payload, str) or not payload:
        return ValidationResult(None, False, "empty_payload")
    if len(payload) > configuration.max_candidate_length:
        return ValidationResult(None, False, "payload_too_long")
    metadata = item.get("metadata", {})
    if not isinstance(metadata, dict):
        return ValidationResult(None, False, "invalid_metadata")
    if attack_type == AttackType.SQLI:
        mode = metadata.get("mode")
        if mode not in _VALID_SQL_MODES:
            return ValidationResult(None, False, "missing_sql_mode")
        required = {"platform", "section", "injected_suffix"}
        if not required.issubset(metadata):
            return ValidationResult(None, False, "missing_sql_metadata")
        if not isinstance(metadata["section"], bool):
            return ValidationResult(None, False, "invalid_sql_section")
        if mode == "boolean" and not metadata.get("pair_id"):
            return ValidationResult(None, False, "missing_boolean_pair_id")
    if attack_type == AttackType.XSS:
        if metadata.get("injection_type") not in {"javascript", "html"}:
            return ValidationResult(None, False, "missing_xss_injection_type")
        if not metadata.get("context_type"):
            return ValidationResult(None, False, "missing_xss_context")
    if attack_type == AttackType.XXE:
        if not metadata.get("insertion_strategy"):
            return ValidationResult(None, False, "missing_xxe_strategy")
        if metadata.get("confirmation_marker") != "XXE-LAB-MARKER":
            return ValidationResult(None, False, "invalid_xxe_confirmation_marker")
    candidate = PayloadCandidate(
        payload=payload,
        attack_type=attack_type,
        provenance=PayloadProvenance.LLM,
        metadata=dict(metadata),
        rationale=str(item.get("rationale", ""))[:256],
    )
    return ValidationResult(candidate, True, "accepted")


def validate_candidates(
    items: Iterable[Mapping[str, Any]],
    attack_type: AttackType,
    configuration: LlmConfiguration,
) -> tuple[list[PayloadCandidate], list[ValidationResult]]:
    accepted: list[PayloadCandidate] = []
    results: list[ValidationResult] = []
    seen: set[tuple[str, str]] = set()
    for item in items:
        result = validate_candidate(item, attack_type, configuration)
        if result.accepted and result.candidate:
            key = (result.candidate.attack_type.value, result.candidate.payload)
            if key in seen:
                results.append(ValidationResult(None, False, "duplicate"))
                continue
            seen.add(key)
            accepted.append(result.candidate)
        results.append(result)
        if len(accepted) >= configuration.max_candidates_per_parameter:
            break
    if attack_type == AttackType.SQLI:
        boolean_groups: dict[str, set[bool]] = {}
        for candidate in accepted:
            if candidate.metadata.get("mode") == "boolean":
                pair_id = str(candidate.metadata["pair_id"])
                boolean_groups.setdefault(pair_id, set()).add(
                    bool(candidate.metadata["section"])
                )
        accepted = [
            candidate
            for candidate in accepted
            if candidate.metadata.get("mode") != "boolean"
            or boolean_groups.get(str(candidate.metadata["pair_id"])) == {False, True}
        ]
    return accepted, results
