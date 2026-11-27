import json

from wapitiCore.definitions.xxe import XxeFinding
from wapitiCore.net import Request
from wapitiCore.report.jsonreportgenerator import JSONReportGenerator


def test_xxe_finding_is_serialized_as_a_vulnerability(tmp_path):
    report = JSONReportGenerator()
    report.set_report_info(
        "http://example.test",
        "folder",
        __import__("time").gmtime(0),
        "Wapiti test",
        None,
        [],
        1,
        0,
    )
    report.add_vulnerability_type(
        XxeFinding.name(),
        XxeFinding.description(),
        XxeFinding.solution(),
        {},
        XxeFinding.wstg_code(),
    )
    report.add_vulnerability(
        module="xxe",
        category=XxeFinding.name(),
        level=3,
        request=Request("http://example.test/xxe"),
        parameter="document",
        info="confirmed XXE",
        wstg=XxeFinding.wstg_code(),
    )

    output = tmp_path / "report.json"
    report.generate_report(output)
    document = json.loads(output.read_text(encoding="utf-8"))

    assert len(document["vulnerabilities"]["XML External Entity"]) == 1
    assert document["vulnerabilities"]["XML External Entity"][0]["module"] == "xxe"
