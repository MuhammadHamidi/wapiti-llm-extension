"""Run paired native-only and LLM-assisted scans through Docker Compose.

The runner only targets the local laboratory. It records incomplete measurements
explicitly and never treats an absent report field as zero.
"""

import argparse
import csv
import json
from datetime import datetime, timezone
from pathlib import Path
import random
import subprocess
import time


def _load_ground_truth(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _finding_urls(report: dict) -> list[str]:
    urls: list[str] = []
    vulnerabilities = report.get("vulnerabilities", {})
    if not isinstance(vulnerabilities, dict):
        return urls
    for findings in vulnerabilities.values():
        if not isinstance(findings, list):
            continue
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            request = finding.get("http_request")
            if isinstance(request, str):
                first_line = request.splitlines()[0] if request.splitlines() else ""
                parts = first_line.split()
                if len(parts) >= 2:
                    urls.append(parts[1])
    return urls


def _scenario_state(case: dict, report: dict) -> str:
    endpoint = case["endpoint"].split("?", 1)[0]
    if endpoint in {url.split("?", 1)[0] for url in _finding_urls(report)}:
        return "confirmed_by_wapiti"
    if not report:
        return "unavailable"
    return "not_reported"


def _run_scan(
    compose_file: Path,
    target: str,
    mode: str,
    output: Path,
    timeout: float,
) -> dict:
    mounted_report = Path("generated_report") / output.name
    command = [
        "docker", "compose", "-f", str(compose_file), "run", "--rm",
        "-e", "WAPITI_LLM_MAX_RETRIES=0",
        "-e", "WAPITI_LLM_MAX_CALLS=4",
        "wapiti",
        "--url", target,
        "--module", "sql,xss",
        "--scope", "folder",
        "--format", "json",
        "--output", f"/artifacts/{output.name}",
        "--llm-enabled" if mode == "llm-assisted" else "--llm-disabled",
    ]
    started = time.monotonic()
    completed = subprocess.run(
        command,
        check=False,
        timeout=timeout,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    report = {}
    if mounted_report.exists():
        try:
            report = json.loads(mounted_report.read_text(encoding="utf-8"))
            output.write_text(
                json.dumps(report, indent=2, sort_keys=True), encoding="utf-8"
            )
        except json.JSONDecodeError:
            report = {}
    return {
        "mode": mode,
        "started_at": datetime.now(timezone.utc).isoformat(),
        "duration_seconds": time.monotonic() - started,
        "return_code": completed.returncode,
        "completed": completed.returncode == 0,
        "report_available": bool(report),
        "report": report,
        "stdout_tail": (completed.stdout or "")[-2000:],
        "stderr_tail": (completed.stderr or "")[-2000:],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", default="http://lab-target:8000/")
    parser.add_argument("--compose-file", default="docker-compose.yml")
    parser.add_argument("--ground-truth", default="experiments/ground_truth.json")
    parser.add_argument("--repetitions", type=int, default=1)
    parser.add_argument("--seed", type=int, default=20261025)
    parser.add_argument("--timeout", type=float, default=600)
    parser.add_argument("--output-directory", default="experiment-artifacts")
    args = parser.parse_args()
    if args.repetitions < 1:
        parser.error("repetitions must be positive")
    if args.target != "http://lab-target:8000/":
        parser.error("benchmark target must be the local Compose laboratory")

    truth = _load_ground_truth(Path(args.ground_truth))
    directory = Path(args.output_directory)
    directory.mkdir(parents=True, exist_ok=True)
    rng = random.Random(args.seed)
    runs = []
    for repetition in range(1, args.repetitions + 1):
        modes = ["native-only", "llm-assisted"]
        rng.shuffle(modes)
        for mode in modes:
            report_path = directory / f"repetition-{repetition}-{mode}.json"
            scan = _run_scan(
                Path(args.compose_file),
                args.target,
                mode,
                report_path,
                args.timeout,
            )
            for case in truth["cases"]:
                runs.append({
                    "repetition": repetition,
                    "scenario_id": case["id"],
                    "attack_type": case["attack_type"],
                    "mode": mode,
                    "state": _scenario_state(case, scan["report"]),
                    "report_available": scan["report_available"],
                    "completed": scan["completed"],
                    "duration_seconds": scan["duration_seconds"],
                    "return_code": scan["return_code"],
                })

    summary = {
        "schema_version": "2",
        "target": args.target,
        "ground_truth": truth["schema_version"],
        "seed": args.seed,
        "repetitions": args.repetitions,
        "runs": runs,
        "limitations": [
            "Candidate execution and independent browser verification are not inferred from accepted candidate counts.",
            "Scenario states are based on matching report URLs and require independent verification.",
        ],
    }
    (directory / "summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8"
    )
    fields = [
        "repetition", "scenario_id", "attack_type", "mode", "state",
        "report_available", "completed", "duration_seconds", "return_code",
    ]
    with (directory / "summary.csv").open("w", newline="", encoding="utf-8") as file_obj:
        writer = csv.DictWriter(file_obj, fieldnames=fields)
        writer.writeheader()
        writer.writerows({field: row[field] for field in fields} for row in runs)
    return 0 if all(row["completed"] for row in runs) else 1


if __name__ == "__main__":
    raise SystemExit(main())
