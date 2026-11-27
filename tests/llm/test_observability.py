import json

import pytest
from prometheus_client import CollectorRegistry, generate_latest

from wapitiCore.llm.infrastructure.artifacts import ArtifactWriter
from wapitiCore.llm.infrastructure.metrics import LlmMetrics


def test_metrics_use_bounded_labels():
    metrics = LlmMetrics(CollectorRegistry())
    metrics.record_outcome("accepted", 2)
    metrics.record_cache("hit")
    metrics.record_provider_error("timeout")

    output = generate_latest(metrics.registry).decode()

    assert "wapiti_llm_candidates_total" in output
    assert 'outcome="accepted"' in output
    assert 'category="timeout"' in output


def test_artifact_writer_persists_schema_and_rejects_path_traversal(tmp_path):
    writer = ArtifactWriter(str(tmp_path))
    destination = writer.write_run("run-1", {"status": "completed"})

    document = json.loads(destination.read_text(encoding="utf-8"))
    assert document["schema_version"] == "1"
    assert document["status"] == "completed"
    with pytest.raises(ValueError):
        writer.write_run("../unsafe", {})


def test_artifact_writer_appends_jsonl_events(tmp_path):
    writer = ArtifactWriter(str(tmp_path))

    destination = writer.append_event(
        "run-1",
        {"event": "generation_response", "raw_response": '{"candidates":[]}'},
    )

    lines = destination.read_text(encoding="utf-8").splitlines()
    document = json.loads(lines[0])
    assert document["event"] == "generation_response"
    assert document["raw_response"] == '{"candidates":[]}'
