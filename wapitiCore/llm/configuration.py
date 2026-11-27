"""Configuration for the optional OpenRouter integration."""

from dataclasses import dataclass
import os
from typing import Mapping
from urllib.parse import urlparse


class InvalidLlmConfiguration(ValueError):
    """Raised when explicitly enabled LLM configuration is not actionable."""


def _env_value(env: Mapping[str, str], name: str, default: str) -> str:
    return env.get(name, default)


def _env_int(env: Mapping[str, str], name: str, default: int, minimum: int = 0) -> int:
    raw = _env_value(env, name, str(default))
    try:
        value = int(raw)
    except ValueError as error:
        raise InvalidLlmConfiguration(f"{name} must be an integer") from error
    if value < minimum:
        raise InvalidLlmConfiguration(f"{name} must be at least {minimum}")
    return value


def _env_float(env: Mapping[str, str], name: str, default: float, minimum: float = 0.0) -> float:
    raw = _env_value(env, name, str(default))
    try:
        value = float(raw)
    except ValueError as error:
        raise InvalidLlmConfiguration(f"{name} must be a number") from error
    if value < minimum:
        raise InvalidLlmConfiguration(f"{name} must be at least {minimum}")
    return value


@dataclass(frozen=True)
class LlmConfiguration:
    enabled: bool = False
    api_key: str | None = None
    model: str | None = None
    base_url: str = "https://openrouter.ai/api/v1"
    timeout: float = 20.0
    max_retries: int = 2
    max_concurrent_calls: int = 2
    max_calls_per_scan: int = 20
    max_candidates_per_parameter: int = 3
    max_candidate_length: int = 512
    max_context_length: int = 4096
    max_response_size: int = 65536
    max_output_tokens: int = 1024
    disable_reasoning: bool = True
    generation_time_budget: float = 120.0
    cache_capacity: int = 256
    metrics_enabled: bool = False
    metrics_address: str = "127.0.0.1"
    metrics_port: int = 9464
    artifact_directory: str = "llm-artifacts"

    @classmethod
    def from_environment(
        cls, enabled: bool = False, env: Mapping[str, str] | None = None
    ) -> "LlmConfiguration":
        values = os.environ if env is None else env
        config = cls(
            enabled=enabled,
            api_key=values.get("OPENROUTER_API_KEY"),
            model=values.get("WAPITI_LLM_MODEL"),
            base_url=_env_value(values, "WAPITI_LLM_BASE_URL", cls.base_url),
            timeout=_env_float(values, "WAPITI_LLM_TIMEOUT", cls.timeout, 0.1),
            max_retries=_env_int(values, "WAPITI_LLM_MAX_RETRIES", cls.max_retries),
            max_concurrent_calls=_env_int(
                values, "WAPITI_LLM_MAX_CONCURRENT_CALLS", cls.max_concurrent_calls, 1
            ),
            max_calls_per_scan=_env_int(values, "WAPITI_LLM_MAX_CALLS", cls.max_calls_per_scan),
            max_candidates_per_parameter=_env_int(
                values, "WAPITI_LLM_MAX_CANDIDATES_PER_PARAMETER",
                cls.max_candidates_per_parameter, 1
            ),
            max_candidate_length=_env_int(
                values, "WAPITI_LLM_MAX_CANDIDATE_LENGTH", cls.max_candidate_length, 1
            ),
            max_context_length=_env_int(
                values, "WAPITI_LLM_MAX_CONTEXT_LENGTH", cls.max_context_length, 1
            ),
            max_response_size=_env_int(
                values, "WAPITI_LLM_MAX_RESPONSE_SIZE", cls.max_response_size, 1
            ),
            max_output_tokens=_env_int(
                values, "WAPITI_LLM_MAX_OUTPUT_TOKENS", cls.max_output_tokens, 1
            ),
            disable_reasoning=values.get(
                "WAPITI_LLM_DISABLE_REASONING", "true"
            ).lower()
            in {"1", "true", "yes"},
            generation_time_budget=_env_float(
                values, "WAPITI_LLM_GENERATION_TIME_BUDGET",
                cls.generation_time_budget, 0.1
            ),
            cache_capacity=_env_int(values, "WAPITI_LLM_CACHE_CAPACITY", cls.cache_capacity),
            metrics_enabled=values.get(
                "WAPITI_LLM_METRICS_ENABLED",
                values.get("METRICS_ENABLED", "false"),
            ).lower()
            in {"1", "true", "yes"},
            metrics_address=_env_value(
                values,
                "WAPITI_LLM_METRICS_ADDRESS",
                values.get("METRICS_ADDRESS", cls.metrics_address),
            ),
            metrics_port=_env_int(
                values,
                "WAPITI_LLM_METRICS_PORT",
                int(values.get("METRICS_PORT", cls.metrics_port)),
                1,
            ),
            artifact_directory=_env_value(
                values, "WAPITI_LLM_ARTIFACT_DIRECTORY", cls.artifact_directory
            ),
        )
        config.validate()
        return config

    def validate(self) -> None:
        if not self.enabled:
            return
        if not self.api_key:
            raise InvalidLlmConfiguration(
                "OPENROUTER_API_KEY is required when LLM mode is enabled"
            )
        if not self.model:
            raise InvalidLlmConfiguration(
                "WAPITI_LLM_MODEL is required when LLM mode is enabled"
            )
        parsed = urlparse(self.base_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise InvalidLlmConfiguration(
                "WAPITI_LLM_BASE_URL must be an absolute HTTP(S) URL"
            )
