"""Unit tests for JSON reporter (RED phase - written before implementation)."""

import json
import sys
from datetime import datetime, timedelta

from cyber_ai_test.models import (
    Alert,
    Report,
    SeverityLevel,
)
from cyber_ai_test.reporter import JSONReporter, generate_report


class TestJSONReporter:
    """Tests for JSONReporter class."""

    def test_report_structure_complete(self) -> None:
        """Test that report has all required fields."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        report = Report(
            metadata={
                "generated_at": base_time.isoformat(),
                "log_file": "/var/log/auth.log",
                "processing_time_ms": 123,
            },
            summary={
                "total_lines_processed": 1000,
                "total_failed_attempts": 50,
                "unique_ips": 10,
                "alerts_by_severity": {"low": 5, "medium": 3, "high": 1, "critical": 0},
            },
            alerts=[],
            top_offenders=[],
        )

        reporter = JSONReporter()
        output = reporter.generate(report, pretty=False)
        data = json.loads(output)

        # Check all required top-level keys
        assert "metadata" in data
        assert "summary" in data
        assert "alerts" in data
        assert "top_offenders" in data

    def test_report_with_alerts(self) -> None:
        """Test report includes alerts array with correct structure."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        alert = Alert(
            ip="192.168.1.100",
            severity=SeverityLevel.HIGH,
            pattern="brute_force",
            attempt_count=25,
            unique_users=5,
            time_window_start=base_time,
            time_window_end=base_time + timedelta(minutes=4),
            details={"velocity": 6.25, "odd_hours": True},
        )
        report = Report(
            metadata={"generated_at": base_time.isoformat()},
            summary={
                "total_lines_processed": 100,
                "total_failed_attempts": 25,
                "unique_ips": 1,
                "alerts_by_severity": {"low": 0, "medium": 0, "high": 1, "critical": 0},
            },
            alerts=[alert],
            top_offenders=[{"ip": "192.168.1.100", "attempts": 25, "severity": "high"}],
        )

        reporter = JSONReporter()
        output = reporter.generate(report, pretty=False)
        data = json.loads(output)

        assert len(data["alerts"]) == 1
        alert_data = data["alerts"][0]
        assert alert_data["ip"] == "192.168.1.100"
        assert alert_data["severity"] == "high"
        assert alert_data["pattern"] == "brute_force"
        assert alert_data["attempt_count"] == 25
        assert alert_data["unique_users"] == 5
        assert "time_window" in alert_data
        assert "details" in alert_data

    def test_report_summary_stats(self) -> None:
        """Test summary includes correct counts."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        report = Report(
            metadata={"generated_at": base_time.isoformat()},
            summary={
                "total_lines_processed": 5000,
                "total_failed_attempts": 200,
                "unique_ips": 50,
                "alerts_by_severity": {"low": 10, "medium": 5, "high": 2, "critical": 1},
            },
            alerts=[],
            top_offenders=[],
        )

        reporter = JSONReporter()
        output = reporter.generate(report, pretty=False)
        data = json.loads(output)

        assert data["summary"]["total_lines_processed"] == 5000
        assert data["summary"]["total_failed_attempts"] == 200
        assert data["summary"]["unique_ips"] == 50
        assert data["summary"]["alerts_by_severity"]["high"] == 2

    def test_report_top_offenders_sorted(self) -> None:
        """Test top offenders sorted by attempt count descending."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        report = Report(
            metadata={"generated_at": base_time.isoformat()},
            summary={
                "total_lines_processed": 1000,
                "total_failed_attempts": 100,
                "unique_ips": 10,
                "alerts_by_severity": {"low": 5, "medium": 3, "high": 2, "critical": 0},
            },
            alerts=[],
            top_offenders=[
                {"ip": "192.168.1.50", "attempts": 10, "severity": "medium"},
                {"ip": "192.168.1.100", "attempts": 25, "severity": "high"},
                {"ip": "10.0.0.1", "attempts": 50, "severity": "critical"},
            ],
        )

        reporter = JSONReporter()
        output = reporter.generate(report, pretty=False)
        data = json.loads(output)

        offenders = data["top_offenders"]
        assert offenders[0]["ip"] == "10.0.0.1"
        assert offenders[0]["attempts"] == 50
        assert offenders[1]["ip"] == "192.168.1.100"
        assert offenders[2]["ip"] == "192.168.1.50"

    def test_report_metadata_includes_timing(self) -> None:
        """Test metadata has generated_at and processing_time_ms."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        report = Report(
            metadata={
                "generated_at": base_time.isoformat(),
                "log_file": "/var/log/auth.log",
                "config_used": {"threshold": 5, "window_minutes": 5},
                "processing_time_ms": 456,
            },
            summary={
                "total_lines_processed": 0,
                "total_failed_attempts": 0,
                "unique_ips": 0,
                "alerts_by_severity": {"low": 0, "medium": 0, "high": 0, "critical": 0},
            },
            alerts=[],
            top_offenders=[],
        )

        reporter = JSONReporter()
        output = reporter.generate(report, pretty=False)
        data = json.loads(output)

        assert data["metadata"]["generated_at"] == base_time.isoformat()
        assert data["metadata"]["processing_time_ms"] == 456
        assert "config_used" in data["metadata"]

    def test_output_to_stdout(self) -> None:
        """Test writing to stdout works."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        report = Report(
            metadata={"generated_at": base_time.isoformat()},
            summary={
                "total_lines_processed": 0,
                "total_failed_attempts": 0,
                "unique_ips": 0,
                "alerts_by_severity": {"low": 0, "medium": 0, "high": 0, "critical": 0},
            },
            alerts=[],
            top_offenders=[],
        )

        reporter = JSONReporter()
        output = reporter.generate(report, pretty=False, output=sys.stdout)

        # Should return the JSON string
        assert isinstance(output, str)
        assert "metadata" in output

    def test_output_to_file(self, tmp_path) -> None:
        """Test writing to file works."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        report = Report(
            metadata={"generated_at": base_time.isoformat()},
            summary={
                "total_lines_processed": 100,
                "total_failed_attempts": 50,
                "unique_ips": 5,
                "alerts_by_severity": {"low": 0, "medium": 0, "high": 0, "critical": 0},
            },
            alerts=[],
            top_offenders=[],
        )

        output_file = tmp_path / "report.json"
        reporter = JSONReporter()
        reporter.generate(report, pretty=False, output=output_file)

        # Verify file was created and contains valid JSON
        assert output_file.exists()
        with open(output_file) as f:
            data = json.load(f)
        assert data["summary"]["total_lines_processed"] == 100

    def test_pretty_print_option(self) -> None:
        """Test JSON pretty print option works."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        report = Report(
            metadata={"generated_at": base_time.isoformat()},
            summary={
                "total_lines_processed": 100,
                "total_failed_attempts": 50,
                "unique_ips": 5,
                "alerts_by_severity": {"low": 0, "medium": 0, "high": 0, "critical": 0},
            },
            alerts=[],
            top_offenders=[],
        )

        reporter = JSONReporter()
        compact = reporter.generate(report, pretty=False)
        pretty = reporter.generate(report, pretty=True)

        # Pretty should have newlines and indentation
        assert "\n" in pretty
        assert "  " in pretty
        # Compact should be more condensed
        assert len(compact) < len(pretty)

    def test_alert_time_window_format(self) -> None:
        """Test alert time_window is formatted correctly."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        alert = Alert(
            ip="192.168.1.100",
            severity=SeverityLevel.HIGH,
            pattern="brute_force",
            attempt_count=25,
            unique_users=5,
            time_window_start=base_time,
            time_window_end=base_time + timedelta(minutes=4),
        )
        report = Report(
            metadata={"generated_at": base_time.isoformat()},
            summary={
                "total_lines_processed": 100,
                "total_failed_attempts": 25,
                "unique_ips": 1,
                "alerts_by_severity": {"low": 0, "medium": 0, "high": 1, "critical": 0},
            },
            alerts=[alert],
            top_offenders=[],
        )

        reporter = JSONReporter()
        output = reporter.generate(report, pretty=False)
        data = json.loads(output)

        alert_data = data["alerts"][0]
        # Time window should be formatted as ISO string range
        assert "time_window" in alert_data
        assert "2024-01-15T10:00:00" in alert_data["time_window"]
        assert "2024-01-15T10:04:00" in alert_data["time_window"]

    def test_empty_alerts_array(self) -> None:
        """Test report with no alerts has empty array."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        report = Report(
            metadata={"generated_at": base_time.isoformat()},
            summary={
                "total_lines_processed": 100,
                "total_failed_attempts": 0,
                "unique_ips": 0,
                "alerts_by_severity": {"low": 0, "medium": 0, "high": 0, "critical": 0},
            },
            alerts=[],
            top_offenders=[],
        )

        reporter = JSONReporter()
        output = reporter.generate(report, pretty=False)
        data = json.loads(output)

        assert data["alerts"] == []
        assert data["top_offenders"] == []

    def test_severity_filter_in_report(self) -> None:
        """Test report can filter by minimum severity."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        alerts = [
            Alert(
                ip="192.168.1.1",
                severity=SeverityLevel.LOW,
                pattern="brute_force",
                attempt_count=3,
                unique_users=1,
                time_window_start=base_time,
                time_window_end=base_time + timedelta(minutes=2),
            ),
            Alert(
                ip="192.168.1.2",
                severity=SeverityLevel.MEDIUM,
                pattern="brute_force",
                attempt_count=5,
                unique_users=1,
                time_window_start=base_time,
                time_window_end=base_time + timedelta(minutes=4),
            ),
            Alert(
                ip="192.168.1.3",
                severity=SeverityLevel.HIGH,
                pattern="brute_force",
                attempt_count=20,
                unique_users=3,
                time_window_start=base_time,
                time_window_end=base_time + timedelta(minutes=4),
            ),
        ]
        report = Report(
            metadata={"generated_at": base_time.isoformat()},
            summary={
                "total_lines_processed": 100,
                "total_failed_attempts": 28,
                "unique_ips": 3,
                "alerts_by_severity": {"low": 1, "medium": 1, "high": 1, "critical": 0},
            },
            alerts=alerts,
            top_offenders=[],
        )

        reporter = JSONReporter()
        # Filter to only HIGH and above
        output = reporter.generate(report, pretty=False, min_severity=SeverityLevel.HIGH)
        data = json.loads(output)

        assert len(data["alerts"]) == 1
        assert data["alerts"][0]["ip"] == "192.168.1.3"

    def test_top_offenders_limit(self) -> None:
        """Test limiting number of top offenders."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        report = Report(
            metadata={"generated_at": base_time.isoformat()},
            summary={
                "total_lines_processed": 1000,
                "total_failed_attempts": 100,
                "unique_ips": 10,
                "alerts_by_severity": {"low": 5, "medium": 3, "high": 2, "critical": 0},
            },
            alerts=[],
            top_offenders=[
                {"ip": f"192.168.1.{i}", "attempts": 100 - i * 10, "severity": "high"}
                for i in range(10)
            ],
        )

        reporter = JSONReporter()
        output = reporter.generate(report, pretty=False, top_n=3)
        data = json.loads(output)

        assert len(data["top_offenders"]) == 3


class TestGenerateReportFunction:
    """Tests for the convenience generate_report function."""

    def test_convenience_function(self) -> None:
        """Test the module-level convenience function."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        report = Report(
            metadata={"generated_at": base_time.isoformat()},
            summary={
                "total_lines_processed": 100,
                "total_failed_attempts": 50,
                "unique_ips": 5,
                "alerts_by_severity": {"low": 0, "medium": 0, "high": 0, "critical": 0},
            },
            alerts=[],
            top_offenders=[],
        )

        output = generate_report(report, pretty=False)
        data = json.loads(output)

        assert data["summary"]["total_lines_processed"] == 100


# Import generate_report for tests
