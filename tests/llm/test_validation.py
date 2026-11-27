import json

import pytest

from wapitiCore.llm.configuration import LlmConfiguration
from wapitiCore.llm.contracts import AttackType
from wapitiCore.llm.validation import parse_provider_output, validate_candidates


def configuration():
    return LlmConfiguration(
        enabled=True,
        api_key="key",
        model="provider/model",
        max_candidates_per_parameter=3,
        max_candidate_length=20,
    )


def test_provider_output_requires_bounded_json_array():
    assert parse_provider_output(
        json.dumps({"candidates": []}), max_size=100
    ) == []

    with pytest.raises(ValueError, match="invalid_json"):
        parse_provider_output("{", max_size=100)

    with pytest.raises(ValueError, match="response_too_large"):
        parse_provider_output("[]", max_size=1)


def test_sql_candidates_require_native_metadata():
    accepted, results = validate_candidates(
        [
            {
                "payload": "' OR 1=1-- ",
                "attack_type": "sqli",
                "metadata": {
                    "mode": "error",
                    "platform": "llm",
                    "section": True,
                    "injected_suffix": "' OR 1=1-- ",
                },
            },
            {"payload": "x", "attack_type": "sqli", "metadata": {}},
        ],
        AttackType.SQLI,
        configuration(),
    )

    assert [item.payload for item in accepted] == ["' OR 1=1-- "]
    assert results[1].reason == "missing_sql_mode"


def test_boolean_candidates_need_pair_id_and_duplicates_are_rejected():
    item = {
        "payload": "x",
        "attack_type": "sqli",
        "metadata": {
            "mode": "boolean",
            "platform": "llm",
            "section": True,
            "injected_suffix": "x",
            "pair_id": "p1",
        },
    }
    opposite = {
        **item,
        "payload": "y",
        "metadata": {**item["metadata"], "section": False},
    }
    accepted, results = validate_candidates(
        [item, opposite, item], AttackType.SQLI, configuration()
    )

    assert len(accepted) == 2
    assert results[-1].reason == "duplicate"


def test_payload_length_and_attack_type_are_rejected():
    accepted, results = validate_candidates(
        [
            {
                "payload": "this candidate is too long",
                "attack_type": "xss",
                "metadata": {},
            },
            {"payload": "x", "attack_type": "sqli", "metadata": {}},
        ],
        AttackType.XSS,
        configuration(),
    )

    assert not accepted
    assert results[0].reason == "payload_too_long"
    assert results[1].reason == "attack_type_mismatch"


def test_xxe_candidates_require_safe_fixture_confirmation_metadata():
    candidate = {
        "payload": "<!DOCTYPE request [<!ENTITY xxe SYSTEM \"http://lab-target:8000/xxe-fixture\">]><request>&xxe;</request>",
        "attack_type": "xxe",
        "metadata": {
            "insertion_strategy": "preserve_request_root",
            "confirmation_marker": "XXE-LAB-MARKER",
        },
    }
    xxe_configuration = LlmConfiguration(
        enabled=True,
        api_key="key",
        model="provider/model",
        max_candidates_per_parameter=3,
        max_candidate_length=512,
    )
    accepted, results = validate_candidates(
        [candidate], AttackType.XXE, xxe_configuration
    )

    assert len(accepted) == 1
    assert results[0].reason == "accepted"

    unsafe = {**candidate, "metadata": {**candidate["metadata"], "confirmation_marker": "root:x"}}
    accepted, results = validate_candidates(
        [unsafe], AttackType.XXE, xxe_configuration
    )
    assert not accepted
    assert results[0].reason == "invalid_xxe_confirmation_marker"
