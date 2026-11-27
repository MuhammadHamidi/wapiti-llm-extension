import json

import httpx
import pytest
import respx

from wapitiCore.llm.configuration import LlmConfiguration
from wapitiCore.llm.contracts import AttackType, SanitizedRequestContext
from wapitiCore.llm.infrastructure.openrouter import OpenRouterProvider, OpenRouterError


def context():
    return SanitizedRequestContext(
        method="GET",
        path="/",
        parameter_name="q",
        parameter_location="query",
        value_type="string",
        value_preview="hello",
        content_type="unknown",
        attack_type=AttackType.SQLI,
    )


@pytest.mark.asyncio
@respx.mock
async def test_openrouter_uses_chat_completion_contract():
    route = respx.post("https://router.test/v1/chat/completions").mock(
        return_value=httpx.Response(
            200,
            json={"choices": [{"message": {"content": '{"candidates":[]}'}}]},
        )
    )
    provider = OpenRouterProvider(
        LlmConfiguration(
            enabled=True,
            api_key="key",
            model="provider/model",
            base_url="https://router.test/v1",
        )
    )

    result = await provider.generate(context(), AttackType.SQLI)

    assert result == '{"candidates":[]}'
    assert route.called
    assert route.calls[0].request.headers["authorization"] == "Bearer key"
    payload = json.loads(route.calls[0].request.content)
    assert payload["max_tokens"] == 1024
    assert payload["reasoning"] == {"enabled": False}
    assert payload["response_format"] == {"type": "json_object"}
    prompt = payload["messages"][1]["content"]
    assert 'section must be the JSON boolean true or false' in prompt
    assert '"section":"boolean"' in prompt
    await provider.close()


@pytest.mark.asyncio
@respx.mock
async def test_openrouter_does_not_retry_authentication_errors():
    route = respx.post("https://router.test/v1/chat/completions").mock(
        return_value=httpx.Response(401)
    )
    provider = OpenRouterProvider(
        LlmConfiguration(
            enabled=True,
            api_key="key",
            model="provider/model",
            base_url="https://router.test/v1",
            max_retries=3,
        )
    )

    with pytest.raises(OpenRouterError, match="authentication"):
        await provider.generate(context(), AttackType.SQLI)

    assert route.call_count == 1
    await provider.close()


@pytest.mark.asyncio
@respx.mock
async def test_empty_content_details_exclude_reasoning():
    respx.post("https://router.test/v1/chat/completions").mock(
        return_value=httpx.Response(
            200,
            json={
                "id": "completion-id",
                "model": "provider/model",
                "choices": [
                    {
                        "index": 0,
                        "finish_reason": "length",
                        "message": {
                            "role": "assistant",
                            "content": None,
                            "reasoning": "internal chain of thought",
                            "reasoning_details": [{"text": "more internal data"}],
                        },
                    }
                ],
                "usage": {"total_tokens": 12},
            },
        )
    )
    provider = OpenRouterProvider(
        LlmConfiguration(
            enabled=True,
            api_key="key",
            model="provider/model",
            base_url="https://router.test/v1",
        )
    )

    with pytest.raises(OpenRouterError) as error:
        await provider.generate(context(), AttackType.SQLI)

    details = error.value.details["response_body"]
    assert "internal chain of thought" not in details
    assert "reasoning_details" not in details
    assert '"content": null' in details
    await provider.close()
