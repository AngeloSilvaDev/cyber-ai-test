"""Unit tests for data models (RED phase - written before implementation)."""

from datetime import datetime, timedelta
from typing import Any

import pytest
from pydantic import ValidationError

from cyber_ai_test.models import (
    Alert,
    Config,
    DetectionConfig,
    EventType,
    IPAttempts,
    LogEntry,
    ProcessingConfig,
    Report,
    SeverityConfig,
    SeverityLevel,
)


class TestEventType:
    """Tests for EventType enum."""

    def test_event_type_values(self) -> None:
        """Test that EventType has all required values."""
        assert EventType.FAILED_PASSWORD.value == "failed_password"
        assert EventType.INVALID_USER.value == "invalid_user"
        assert EventType.ACCEPTED_PASSWORD.value == "accepted_password"
        assert EventType.CONNECTION_CLOSED.value == "connection_closed"
        assert EventType.DISCONNECTED.value == "disconnected"
        assert EventType.OTHER.value == "other"


class TestSeverityLevel:
    """Tests for SeverityLevel enum."""

    def test_severity_level_values(self) -> None:
        """Test that SeverityLevel has correct values."""
        assert SeverityLevel.LOW.value == "low"
        assert SeverityLevel.MEDIUM.value == "medium"
        assert SeverityLevel.HIGH.value == "high"
        assert SeverityLevel.CRITICAL.value == "critical"

    def test_severity_level_ordering(self) -> None:
        """Test severity levels can be ordered by severity."""
        levels = [SeverityLevel.LOW, SeverityLevel.MEDIUM, SeverityLevel.HIGH, SeverityLevel.CRITICAL]
        # Should be able to compare
        assert levels[0] < levels[1] < levels[2] < levels[3]


class TestLogEntry:
    """Tests for LogEntry model."""

    def test_valid_ssh_failed_login_parsing(self) -> None:
        """Test creating a valid failed SSH login entry."""
        entry = LogEntry(
            timestamp=datetime(2024, 1, 15, 10, 23, 45),
            ip="192.168.1.100",
            username="user1",
            event_type=EventType.FAILED_PASSWORD,
            raw_message="Failed password for user1 from 192.168.1.100 port 22 ssh2",
        )
        assert entry.ip == "192.168.1.100"
        assert entry.username == "user1"
        assert entry.event_type == EventType.FAILED_PASSWORD

    def test_valid_ssh_success_login_parsing(self) -> None:
        """Test creating a valid successful SSH login entry."""
        entry = LogEntry(
            timestamp=datetime(2024, 1, 15, 10, 23, 47),
            ip="192.168.1.100",
            username="user1",
            event_type=EventType.ACCEPTED_PASSWORD,
            raw_message="Accepted password for user1 from 192.168.1.100 port 22 ssh2",
        )
        assert entry.event_type == EventType.ACCEPTED_PASSWORD

    def test_invalid_ip_handling(self) -> None:
        """Test that invalid IP addresses are rejected."""
        with pytest.raises(ValidationError):
            LogEntry(
                timestamp=datetime(2024, 1, 15, 10, 23, 45),
                ip="not-an-ip",
                username="user1",
                event_type=EventType.FAILED_PASSWORD,
                raw_message="test",
            )

    def test_ipv6_address_accepted(self) -> None:
        """Test that IPv6 addresses are accepted."""
        entry = LogEntry(
            timestamp=datetime(2024, 1, 15, 10, 23, 45),
            ip="::1",
            username="user1",
            event_type=EventType.FAILED_PASSWORD,
            raw_message="test",
        )
        assert entry.ip == "::1"

    def test_timestamp_parsing_various_formats(self) -> None:
        """Test timestamp handling with various datetime objects."""
        # Standard datetime
        dt1 = datetime(2024, 1, 15, 10, 23, 45)
        entry1 = LogEntry(
            timestamp=dt1,
            ip="192.168.1.100",
            username="user1",
            event_type=EventType.FAILED_PASSWORD,
            raw_message="test",
        )
        assert entry1.timestamp == dt1

        # With microseconds
        dt2 = datetime(2024, 1, 15, 10, 23, 45, 123456)
        entry2 = LogEntry(
            timestamp=dt2,
            ip="192.168.1.100",
            username="user1",
            event_type=EventType.FAILED_PASSWORD,
            raw_message="test",
        )
        assert entry2.timestamp == dt2

    def test_log_entry_immutable(self) -> None:
        """Test that LogEntry is immutable (frozen)."""
        entry = LogEntry(
            timestamp=datetime(2024, 1, 15, 10, 23, 45),
            ip="192.168.1.100",
            username="user1",
            event_type=EventType.FAILED_PASSWORD,
            raw_message="test",
        )
        with pytest.raises(ValidationError):
            entry.ip = "10.0.0.1"  # type: ignore


class TestIPAttempts:
    """Tests for IPAttempts model."""

    def test_aggregation_by_ip(self) -> None:
        """Test creating IPAttempts with aggregated data."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        attempts = IPAttempts(
            ip="192.168.1.100",
            attempt_count=5,
            first_attempt=base_time,
            last_attempt=base_time + timedelta(minutes=4),
            unique_users={"root", "admin", "user"},
            timestamps=[
                base_time,
                base_time + timedelta(minutes=1),
                base_time + timedelta(minutes=2),
                base_time + timedelta(minutes=3),
                base_time + timedelta(minutes=4),
            ],
        )
        assert attempts.ip == "192.168.1.100"
        assert attempts.attempt_count == 5
        assert len(attempts.unique_users) == 3

    def test_time_window_calculation(self) -> None:
        """Test time window duration calculation."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        attempts = IPAttempts(
            ip="192.168.1.100",
            attempt_count=5,
            first_attempt=base_time,
            last_attempt=base_time + timedelta(minutes=4),
            unique_users={"root"},
            timestamps=[base_time + timedelta(minutes=i) for i in range(5)],
        )
        window = attempts.time_window
        assert window == timedelta(minutes=4)

    def test_unique_users_tracking(self) -> None:
        """Test tracking unique usernames per IP."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        attempts = IPAttempts(
            ip="192.168.1.100",
            attempt_count=5,
            first_attempt=base_time,
            last_attempt=base_time + timedelta(minutes=4),
            unique_users={"root", "admin", "user", "test", "ubuntu"},
            timestamps=[base_time + timedelta(minutes=i) for i in range(5)],
        )
        assert len(attempts.unique_users) == 5
        assert "root" in attempts.unique_users

    def test_empty_timestamps_handled(self) -> None:
        """Test handling of empty timestamps list."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        attempts = IPAttempts(
            ip="192.168.1.100",
            attempt_count=0,
            first_attempt=base_time,
            last_attempt=base_time,
            unique_users=set(),
            timestamps=[],
        )
        assert attempts.time_window == timedelta(0)

    def test_ip_attempts_immutable(self) -> None:
        """Test that IPAttempts is immutable."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        attempts = IPAttempts(
            ip="192.168.1.100",
            attempt_count=5,
            first_attempt=base_time,
            last_attempt=base_time + timedelta(minutes=4),
            unique_users={"root"},
            timestamps=[base_time],
        )
        with pytest.raises(ValidationError):
            attempts.attempt_count = 10  # type: ignore


class TestAlert:
    """Tests for Alert model."""

    def test_alert_creation_with_all_fields(self) -> None:
        """Test Alert model with all required fields."""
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
        assert alert.ip == "192.168.1.100"
        assert alert.severity == SeverityLevel.HIGH
        assert alert.pattern == "brute_force"
        assert alert.attempt_count == 25

    def test_alert_defaults(self) -> None:
        """Test Alert with minimal required fields."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        alert = Alert(
            ip="192.168.1.100",
            severity=SeverityLevel.LOW,
            pattern="brute_force",
            attempt_count=3,
            unique_users=1,
            time_window_start=base_time,
            time_window_end=base_time + timedelta(minutes=2),
        )
        assert alert.details == {}
        assert alert.unique_users == 1

    def test_severity_enum_values(self) -> None:
        """Test that SeverityLevel enum works in Alert."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        for severity in SeverityLevel:
            alert = Alert(
                ip="192.168.1.100",
                severity=severity,
                pattern="test",
                attempt_count=1,
                unique_users=1,
                time_window_start=base_time,
                time_window_end=base_time,
            )
            assert alert.severity == severity


class TestConfig:
    """Tests for Config model and sub-configs."""

    def test_default_config_values(self) -> None:
        """Test default configuration values."""
        config = Config()
        assert config.detection.failed_attempt_threshold == 5
        assert config.detection.time_window_minutes == 5
        assert config.detection.min_unique_users_for_suspicious == 2
        assert config.detection.odd_hours_start == 0
        assert config.detection.odd_hours_end == 6

    def test_detection_config_validation(self) -> None:
        """Test detection config validation."""
        # Valid config
        det = DetectionConfig(
            failed_attempt_threshold=3,
            time_window_minutes=10,
            min_unique_users_for_suspicious=2,
            odd_hours_start=22,
            odd_hours_end=6,
        )
        assert det.failed_attempt_threshold == 3

        # Invalid: threshold must be positive
        with pytest.raises(ValidationError):
            DetectionConfig(failed_attempt_threshold=0)

        # Invalid: time window must be positive
        with pytest.raises(ValidationError):
            DetectionConfig(time_window_minutes=-1)

        # Invalid: odd hours out of range
        with pytest.raises(ValidationError):
            DetectionConfig(odd_hours_start=25)

    def test_severity_config_validation(self) -> None:
        """Test severity config validation."""
        sev = SeverityConfig(
            attempt_count_weight=0.4,
            unique_users_weight=0.2,
            velocity_weight=0.2,
            odd_hours_weight=0.1,
            pattern_weight=0.1,
            low_max_score=0.3,
            medium_max_score=0.5,
            high_max_score=0.8,
        )
        assert sev.low_max_score == 0.3

        # Weights must sum to 1.0
        with pytest.raises(ValidationError):
            SeverityConfig(
                attempt_count_weight=0.5,
                unique_users_weight=0.5,
                velocity_weight=0.5,
                odd_hours_weight=0.1,
                pattern_weight=0.1,
                low_max_score=0.3,
                medium_max_score=0.5,
                high_max_score=0.8,
            )

    def test_config_from_yaml(self, temp_config_file: Any) -> None:
        """Test loading config from YAML file."""
        config = Config.from_yaml(temp_config_file)
        assert config.detection.failed_attempt_threshold == 3
        assert config.detection.time_window_minutes == 5
        assert "root" in config.patterns.common_usernames

    def test_config_validation_thresholds(self) -> None:
        """Test config validation for positive thresholds."""
        with pytest.raises(ValidationError):
            Config(detection=DetectionConfig(failed_attempt_threshold=-1))

    def test_processing_config_defaults(self) -> None:
        """Test processing config defaults."""
        proc = ProcessingConfig()
        assert proc.max_memory_mb == 500
        assert proc.chunk_size == 10000
        assert proc.skip_malformed_lines is True
        assert proc.log_malformed_lines is False


class TestReport:
    """Tests for Report model."""

    def test_report_serialization(self) -> None:
        """Test Report model serializes to JSON correctly."""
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
        json_str = report.model_dump_json()
        assert "generated_at" in json_str
        assert "1000" in json_str

    def test_report_with_empty_alerts(self) -> None:
        """Test report with no alerts."""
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
        assert len(report.alerts) == 0
        assert len(report.top_offenders) == 0

    def test_report_with_alerts(self) -> None:
        """Test report with alerts."""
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
            top_offenders=[{"ip": "192.168.1.100", "attempts": 25, "severity": "high"}],
        )
        assert len(report.alerts) == 1
        assert report.alerts[0].severity == SeverityLevel.HIGH


# Need to import temp_config_file fixture
