import pytest

from wapitiCore.llm.configuration import InvalidLlmConfiguration, LlmConfiguration


def test_disabled_configuration_does_not_require_provider_credentials():
    config = LlmConfiguration.from_environment(enabled=False, env={})

    assert config.enabled is False


def test_enabled_configuration_requires_model_and_key():
    with pytest.raises(InvalidLlmConfiguration, match="OPENROUTER_API_KEY"):
        LlmConfiguration.from_environment(enabled=True, env={})

    with pytest.raises(InvalidLlmConfiguration, match="WAPITI_LLM_MODEL"):
        LlmConfiguration.from_environment(
            enabled=True, env={"OPENROUTER_API_KEY": "test-key"}
        )


def test_configuration_parses_bounded_values():
    config = LlmConfiguration.from_environment(
        enabled=True,
        env={
            "OPENROUTER_API_KEY": "test-key",
            "WAPITI_LLM_MODEL": "provider/test-model",
            "WAPITI_LLM_MAX_RETRIES": "4",
            "WAPITI_LLM_TIMEOUT": "4.5",
        },
    )

    assert config.max_retries == 4
    assert config.timeout == 4.5
    assert config.max_output_tokens == 1024
    assert config.disable_reasoning is True


def test_configuration_can_enable_reasoning_explicitly():
    config = LlmConfiguration.from_environment(
        enabled=True,
        env={
            "OPENROUTER_API_KEY": "test-key",
            "WAPITI_LLM_MODEL": "provider/test-model",
            "WAPITI_LLM_DISABLE_REASONING": "false",
        },
    )

    assert config.disable_reasoning is False


def test_configuration_rejects_invalid_base_url():
    with pytest.raises(InvalidLlmConfiguration, match="BASE_URL"):
        LlmConfiguration.from_environment(
            enabled=True,
            env={
                "OPENROUTER_API_KEY": "test-key",
                "WAPITI_LLM_MODEL": "provider/test-model",
                "WAPITI_LLM_BASE_URL": "not-a-url",
            },
        )
