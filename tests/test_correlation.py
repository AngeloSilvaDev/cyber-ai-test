from pathlib import Path

import pytest

from cyber_ai_test.main import analyze_log_file, run_analysis
from cyber_ai_test.parsers import ParseError, SSHLogParser


def event(t, text, ip="192.0.2.10", origin="node sshd[30]:", port=3000):
    return f"Jan 10 12:00:{t:02d} {origin} {text} guest from {ip} port {port} ssh2"


def report(tmp_path, events):
    path = tmp_path / "synthetic.log"
    path.write_text("\n".join(events))
    return analyze_log_file(path)


def test_success_splits_window_without_erasing_previous_peak(tmp_path):
    failed = [event(i, "Failed password for") for i in range(10)]
    success = event(5, "Accepted password for")
    assert not report(tmp_path, failed[:4] + [success] + failed[6:])["alerts"]
    result = report(tmp_path, failed[:5] + [success] + failed[6:])
    assert result["alerts"][0]["attempt_count"] == 5
    assert result["summary"]["total_failed_attempts"] == 9


def test_paired_invalid_records_are_counted_once(tmp_path):
    batch = [event(0, "Invalid user"), event(1, "Failed password for invalid user")]
    assert report(tmp_path, batch)["summary"]["total_failed_attempts"] == 1
    for kwargs in [dict(port=3020), dict(origin="node sshd[31]:")]:
        other = event(1, "Failed password for invalid user", **kwargs)
        assert report(tmp_path, [batch[0], other])["summary"]["total_failed_attempts"] == 2
    late = event(10, "Failed password for invalid user")
    assert report(tmp_path, [batch[0], late])["summary"]["total_failed_attempts"] == 2


@pytest.mark.parametrize("line", [
    event(0, "Failed password for", ip="invalid"),
    event(0, "Failed password for", port=70000),
    event(0, "Failed password for", origin="node other[42]:"),
    event(0, "Quoted message Failed password for"),
    "Jan 10 12:00:00 server",
    "Jan 40 12:00:00 node sshd: unknown",
])
def test_malformed_records_follow_parser_policy(line):
    assert SSHLogParser().parse_line(line) is None
    with pytest.raises(ParseError) as error:
        SSHLogParser(skip_malformed=False).parse_line(line, 8)
    assert error.value.line_number == 8


def test_api_normalizes_ipv6_and_runs_to_file(tmp_path: Path):
    import json
    addresses = ["2001:db8::1", "2001:db8:0:0:0:0:0:1"] * 3
    path = tmp_path / "sample.log"
    path.write_text("\n".join(event(t, "Failed password for", ip)
                              for t, ip in enumerate(addresses)))
    output = tmp_path / "alerts.json"
    run_analysis(path, output_path=output, min_severity="low")
    assert json.loads(output.read_text())["alerts"][0]["attempt_count"] == 6
