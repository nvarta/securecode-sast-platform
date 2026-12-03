"""Detection-engine unit tests (no HTTP layer)."""

from __future__ import annotations

from app.services.rules import RULES
from app.services.scan_engine import RuleEngine, ScanEngine, detect_language


def test_language_detection_by_extension():
    assert detect_language("app.py") == "python"
    assert detect_language("server.ts") == "typescript"
    assert detect_language("main.go") == "go"
    assert detect_language("Q.java") == "java"


def test_language_detection_by_content():
    assert detect_language(None, "def f():\n    return 1\n") == "python"
    assert detect_language(None, "const x = require('fs');") == "javascript"
    assert detect_language(None, "public class A { }") == "java"


def test_rule_catalogue_covers_all_languages():
    engine = RuleEngine()
    assert set(RULES) == set(engine.languages())
    for language, rules in RULES.items():
        assert rules, f"{language} has no rules"
    assert engine.rule_count() >= 40


def test_python_rules():
    code = (
        "import os, pickle, random\n"
        "password = 'super-secret-value'\n"
        "os.system('rm -rf ' + target)\n"
        "pickle.loads(payload)\n"
        "token = random.random()\n"
        "eval(request.args['x'])\n"
        "print(password)\n"
    )
    report = ScanEngine().scan(code, "python", use_ml=False)
    types = {finding.type for finding in report.findings}
    assert "Command Injection" in types
    assert "Insecure Deserialization" in types
    assert "Hardcoded Secret" in types
    assert "Insecure Random" in types
    assert "Remote Code Execution" in types
    assert "Information Disclosure" in types
    # highest severity sorts first
    assert report.findings[0].severity == "critical"


def test_javascript_rules():
    code = 'el.innerHTML = "<b>" + userInput + "</b>";\nconst r = eval(input);\ndb.query(`SELECT * FROM t WHERE id = ${id}`);\n'
    report = ScanEngine().scan(code, "javascript", use_ml=False)
    types = {finding.type for finding in report.findings}
    assert "Cross-Site Scripting" in types
    assert "Remote Code Execution" in types
    assert "SQL Injection" in types


def test_comments_are_ignored_for_code_rules():
    code = "# os.system(cmd)  # this is just documentation\nx = 1\n"
    report = ScanEngine().scan(code, "python", use_ml=False)
    assert not any(finding.type == "Command Injection" for finding in report.findings)


def test_todo_markers_still_detected_in_comments():
    code = "# TODO: remove hardcoded key before launch\nx = 1\n"
    report = ScanEngine().scan(code, "python", use_ml=False)
    assert any(finding.type == "Code Quality" for finding in report.findings)


def test_distinct_lines_report_distinct_findings():
    code = "os.system('ls ' + path)\nos.system('ls ' + path)\n"
    report = ScanEngine().scan(code, "python", use_ml=False)
    command_injections = [f for f in report.findings if f.type == "Command Injection"]
    assert len(command_injections) == 2
    assert {f.line_number for f in command_injections} == {1, 2}


def test_python_syntax_error_reported_but_scan_continues():
    code = "def broken(:\n    os.system(cmd)\n"
    report = ScanEngine().scan(code, "python", use_ml=False)
    assert any(finding.type == "Parse Error" for finding in report.findings)


def test_severity_summary_counts():
    report = ScanEngine().scan("eval(input)\nimport random\nrandom.random()\n", "python", use_ml=False)
    summary = report.severity_summary()
    assert summary["critical"] >= 1
    assert summary["medium"] >= 1
    assert sum(summary.values()) == len(report.findings)


def test_ml_disabled_by_default_in_tests():
    report = ScanEngine().scan("x = 1\n", "python")
    assert report.metadata["ml_used"] is False
