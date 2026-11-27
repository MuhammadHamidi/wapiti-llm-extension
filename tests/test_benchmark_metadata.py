import json
from pathlib import Path

from experiments.runner import _scenario_state


def test_ground_truth_has_distinct_context_scenarios():
    document = json.loads(
        (Path(__file__).parents[1] / "experiments" / "ground_truth.json").read_text(
            encoding="utf-8"
        )
    )
    ids = {case["id"] for case in document["cases"]}

    assert {
        "sqli-like-expression",
        "sqli-parenthesized",
        "xss-attribute-value",
        "xss-javascript-string",
        "xss-json-string",
        "xss-js-expression",
    } <= ids


def test_scenario_state_requires_matching_report_endpoint():
    case = {"endpoint": "/product-like?q=notebook"}
    report = {
        "vulnerabilities": {
            "SQL Injection": [
                {"http_request": "GET /product?id=1 HTTP/1.1\nhost: lab-target:8000"}
            ]
        }
    }

    assert _scenario_state(case, report) == "not_reported"


def test_scenario_state_reports_matching_endpoint():
    case = {"endpoint": "/product-like?q=notebook"}
    report = {
        "vulnerabilities": {
            "SQL Injection": [
                {
                    "http_request": (
                        "GET /product-like?q=notebook HTTP/1.1\n"
                        "host: lab-target:8000"
                    )
                }
            ]
        }
    }

    assert _scenario_state(case, report) == "confirmed_by_wapiti"
