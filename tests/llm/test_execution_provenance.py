import json

from wapitiCore.llm.contracts import AttackType, PayloadCandidate
from wapitiCore.llm.infrastructure.artifacts import ArtifactWriter
from wapitiCore.llm.service import LlmGenerationService
from wapitiCore.llm.configuration import LlmConfiguration


class UnusedProvider:
    async def generate(self, *_args, **_kwargs):
        raise AssertionError("provider must not be called")


def test_candidate_execution_is_persisted(tmp_path):
    artifact_writer = ArtifactWriter(str(tmp_path))
    service = LlmGenerationService(
        LlmConfiguration(enabled=True),
        UnusedProvider(),
        artifacts=artifact_writer,
        run_id="run-1",
    )
    candidate = PayloadCandidate(
        payload="<request>&xxe;</request>",
        attack_type=AttackType.XXE,
        metadata={"confirmation_marker": "XXE-LAB-MARKER"},
    )

    service.record_candidate_execution(
        AttackType.XXE,
        candidate,
        request_url="http://lab-target:8000/xxe-wrapped",
        parameter="document",
        confirmed=True,
        marker="XXE-LAB-MARKER",
    )

    records = [
        json.loads(line)
        for line in (tmp_path / "run-1.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert records == [{
        "attack_type": "xxe",
        "candidate": {
            "metadata": {"confirmation_marker": "XXE-LAB-MARKER"},
            "payload": "<request>&xxe;</request>",
            "provenance": "llm",
        },
        "confirmed": True,
        "confirmation_marker": "XXE-LAB-MARKER",
        "event": "candidate_execution",
        "parameter": "document",
        "request_url": "http://lab-target:8000/xxe-wrapped",
        "recorded_at": records[0]["recorded_at"],
        "schema_version": "1",
    }]
