"""Durable, bounded per-run JSON artifacts."""

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any


class ArtifactWriter:
    def __init__(self, directory: str):
        self.directory = Path(directory)

    def write_run(self, run_id: str, document: dict[str, Any]) -> Path:
        if not run_id or any(character in run_id for character in '/\\'):
            raise ValueError("run_id must be a simple non-empty identifier")
        self.directory.mkdir(parents=True, exist_ok=True)
        bounded = dict(document)
        bounded.setdefault("schema_version", "1")
        bounded.setdefault(
            "completed_at", datetime.now(timezone.utc).isoformat()
        )
        destination = self.directory / f"{run_id}.json"
        temporary = destination.with_suffix(".json.tmp")
        temporary.write_text(
            json.dumps(bounded, ensure_ascii=True, sort_keys=True),
            encoding="utf-8",
        )
        temporary.replace(destination)
        return destination

    def event_path(self, run_id: str) -> Path:
        if not run_id or any(character in run_id for character in '/\\'):
            raise ValueError("run_id must be a simple non-empty identifier")
        self.directory.mkdir(parents=True, exist_ok=True)
        return self.directory / f"{run_id}.jsonl"

    def append_event(self, run_id: str, event: dict[str, Any]) -> Path:
        destination = self.event_path(run_id)
        bounded = dict(event)
        bounded.setdefault("schema_version", "1")
        bounded.setdefault("recorded_at", datetime.now(timezone.utc).isoformat())
        with destination.open("a", encoding="utf-8") as file_obj:
            file_obj.write(json.dumps(bounded, ensure_ascii=True, sort_keys=True))
            file_obj.write("\n")
        return destination
