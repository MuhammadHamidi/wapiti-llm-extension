"""Bounded and conservative request-context sanitization."""

from urllib.parse import urlsplit
import re

from wapitiCore.attack.attack import Parameter, ParameterSituation
from wapitiCore.llm.contracts import AttackType, ReflectionContext, SanitizedRequestContext
from wapitiCore.net import Request


_SENSITIVE_NAME = re.compile(
    r"(pass(word)?|secret|token|auth|api[_-]?key|cookie|session|csrf|jwt)",
    re.IGNORECASE,
)
_SENSITIVE_VALUE = re.compile(
    r"(bearer\s+|eyJ[a-zA-Z0-9_-]{10,}\.?|[a-f0-9]{32,})", re.IGNORECASE
)


def _location(situation: ParameterSituation) -> str:
    if situation == ParameterSituation.QUERY_STRING:
        return "query"
    if situation == ParameterSituation.POST_BODY:
        return "body"
    if situation == ParameterSituation.MULTIPART:
        return "multipart"
    if situation == ParameterSituation.JSON_BODY:
        return "json"
    return "other"


def sanitize_value(name: str, value: object, limit: int = 128) -> tuple[str, str]:
    text = str(value or "")
    if _SENSITIVE_NAME.search(name) or _SENSITIVE_VALUE.search(text):
        return "redacted", "sensitive"
    bounded = text[:limit]
    if bounded != text:
        bounded += "..."
    if not bounded:
        return "", "empty"
    if bounded.isdigit():
        value_type = "integer"
    elif bounded.lower() in {"true", "false"}:
        value_type = "boolean"
    else:
        value_type = "string"
    return bounded, value_type


def build_request_context(
    request: Request,
    parameter: Parameter,
    attack_type: AttackType,
    max_length: int = 4096,
) -> SanitizedRequestContext:
    path = urlsplit(request.path).path or "/"
    values = request.get_params
    if parameter.situation == ParameterSituation.POST_BODY and isinstance(request.post_params, list):
        values = request.post_params
    value = next((item[1] for item in values if item[0] == parameter.name), "")
    preview, value_type = sanitize_value(parameter.name, value)
    content_type = request.enctype or "unknown"
    context = SanitizedRequestContext(
        method=request.method,
        path=path[:max_length],
        parameter_name=parameter.display_name[:128],
        parameter_location=_location(parameter.situation),
        value_type=value_type,
        value_preview=preview,
        content_type=content_type[:128],
        attack_type=attack_type,
    )
    return context


def sanitize_reflection_context(context: dict[str, str]) -> ReflectionContext:
    return ReflectionContext(
        context_type=context.get("type", "")[:32],
        tag=context.get("tag", "")[:32],
        attribute=context.get("name", "")[:64],
        quote=context.get("quote", "")[:1],
        executable=context.get("type") in {"script", "event", "attrval"}
        and not context.get("bad_parent"),
    )
