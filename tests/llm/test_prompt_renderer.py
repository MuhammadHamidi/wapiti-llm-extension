from wapitiCore.llm.contracts import AttackType, SanitizedRequestContext
from wapitiCore.llm.prompt_renderer import PromptRenderer


def _context(attack_type: AttackType) -> SanitizedRequestContext:
    return SanitizedRequestContext(
        method="POST",
        path="/import",
        parameter_name="document",
        parameter_location="body",
        value_type="string",
        value_preview="<root/>",
        content_type="application/xml",
        attack_type=attack_type,
    )


def test_renderer_loads_versioned_sqli_template():
    renderer = PromptRenderer()
    prompt = renderer.render(
        _context(AttackType.SQLI),
        AttackType.SQLI,
        {},
        "boolean",
    )

    assert "native-compatible fields" in prompt
    assert "Attack type" not in prompt
    assert renderer.render_system(AttackType.SQLI).startswith("You produce")


def test_renderer_supports_xxe_and_ssrf_templates():
    renderer = PromptRenderer()

    assert "bounded XXE" in renderer.render(
        _context(AttackType.XXE), AttackType.XXE, {}, None
    )
    assert "bounded SSRF" in renderer.render(
        _context(AttackType.SSRF), AttackType.SSRF, {}, None
    )
