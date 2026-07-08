from detection_forge import build_detection, critique_rule


def test_build_detection_generates_rule_events_and_coverage():
    kit = build_detection("T1059", "windows")
    assert "attack.T1059" in kit.rule_yml
    assert "Process Activity" in kit.events_jsonl
    assert "Required fields" in kit.coverage_md


def test_critique_flags_missing_elements():
    findings = critique_rule("title: weak\n")
    assert any("Missing expected rule element" in finding for finding in findings)

