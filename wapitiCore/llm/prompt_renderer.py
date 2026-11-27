"""Load and render versioned, vulnerability-specific prompt templates."""

import json
from pathlib import Path

from jinja2 import Environment, StrictUndefined

from wapitiCore.llm.contracts import AttackType, SanitizedRequestContext


class PromptTemplateError(ValueError):
    """Raised when a prompt template cannot be selected or rendered."""


class PromptRenderer:
    def __init__(self, root: Path | None = None):
        self.root = root or Path(__file__).with_name("prompts")
        self.environment = Environment(
            autoescape=False,
            undefined=StrictUndefined,
            keep_trailing_newline=True,
        )

    def render(
        self,
        context: SanitizedRequestContext,
        attack_type: AttackType,
        reflection_context: dict[str, str] | None,
        technique: str | None,
        version: str = "v1",
    ) -> str:
        template_path = self.root / attack_type.value / version / "candidate.j2"
        if not template_path.is_file():
            raise PromptTemplateError(f"prompt_template_not_found:{attack_type.value}/{version}")
        template = self.environment.from_string(template_path.read_text(encoding="utf-8"))
        hints_path = template_path.with_name("scenario_hints.json")
        hints = json.loads(hints_path.read_text(encoding="utf-8")) if hints_path.is_file() else {}
        return template.render(
            request_context=json.dumps(context.__dict__, sort_keys=True),
            reflection_context=json.dumps(reflection_context or {}, sort_keys=True),
            scenario_hint=str(hints.get(context.path, "")),
            technique=technique,
        )

    def render_system(self, attack_type: AttackType, version: str = "v1") -> str:
        template_path = self.root / attack_type.value / version / "system.j2"
        if not template_path.is_file():
            raise PromptTemplateError(f"system_template_not_found:{attack_type.value}/{version}")
        return self.environment.from_string(
            template_path.read_text(encoding="utf-8")
        ).render()
