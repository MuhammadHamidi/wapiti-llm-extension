from wapitiCore.attack.attack import Parameter, ParameterSituation
from wapitiCore.llm.context import build_request_context, sanitize_value, sanitize_reflection_context
from wapitiCore.llm.contracts import AttackType
from wapitiCore.net import Request


def test_sensitive_values_are_redacted():
    assert sanitize_value("password", "secret") == ("redacted", "sensitive")
    assert sanitize_value("query", "123") == ("123", "integer")


def test_request_context_uses_observed_request_data():
    request = Request("http://example.test/search?q=123")
    context = build_request_context(
        request,
        Parameter("q", ParameterSituation.QUERY_STRING),
        AttackType.SQLI,
    )

    assert context.path == "/search"
    assert context.parameter_name == "q"
    assert context.value_type == "integer"
    assert context.attack_type == AttackType.SQLI


def test_reflection_context_is_bounded_and_preserves_execution_signal():
    context = sanitize_reflection_context(
        {"type": "attrval", "tag": "input", "name": "value", "quote": '"'}
    )

    assert context.attribute == "value"
    assert context.executable is True
