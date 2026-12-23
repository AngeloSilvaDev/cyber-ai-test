"""Pytest configuration and shared fixtures for cyber-ai-test."""

import tempfile
from collections.abc import Generator
from datetime import datetime, timedelta
from pathlib import Path

import pytest
import yaml

from cyber_ai_test.models import (
    Config,
    EventType,
    IPAttempts,
    LogEntry,
)


@pytest.fixture
def sample_config() -> Config:
    """Provide a default test configuration."""
    return Config()


@pytest.fixture
def sample_log_entries() -> list[LogEntry]:
    """Provide sample log entries for testing."""
    base_time = datetime(2024, 1, 15, 10, 0, 0)
    entries = [
        LogEntry(
            timestamp=base_time,
            ip="192.168.1.100",
            username="root",
            event_type=EventType.FAILED_PASSWORD,
            raw_message="Failed password for root from 192.168.1.100 port 22 ssh2",
        ),
        LogEntry(
            timestamp=base_time + timedelta(minutes=1),
            ip="192.168.1.100",
            username="admin",
            event_type=EventType.FAILED_PASSWORD,
            raw_message="Failed password for admin from 192.168.1.100 port 22 ssh2",
        ),
        LogEntry(
            timestamp=base_time + timedelta(minutes=2),
            ip="192.168.1.100",
            username="user",
            event_type=EventType.FAILED_PASSWORD,
            raw_message="Failed password for user from 192.168.1.100 port 22 ssh2",
        ),
        LogEntry(
            timestamp=base_time + timedelta(minutes=3),
            ip="192.168.1.100",
            username="test",
            event_type=EventType.FAILED_PASSWORD,
            raw_message="Failed password for test from 192.168.1.100 port 22 ssh2",
        ),
        LogEntry(
            timestamp=base_time + timedelta(minutes=4),
            ip="192.168.1.100",
            username="ubuntu",
            event_type=EventType.FAILED_PASSWORD,
            raw_message="Failed password for ubuntu from 192.168.1.100 port 22 ssh2",
        ),
    ]
    return entries


@pytest.fixture
def sample_ip_attempts() -> IPAttempts:
    """Provide sample IPAttempts for testing."""
    base_time = datetime(2024, 1, 15, 10, 0, 0)
    return IPAttempts(
        ip="192.168.1.100",
        attempt_count=5,
        first_attempt=base_time,
        last_attempt=base_time + timedelta(minutes=4),
        unique_users={"root", "admin", "user", "test", "ubuntu"},
        timestamps=[
            base_time,
            base_time + timedelta(minutes=1),
            base_time + timedelta(minutes=2),
            base_time + timedelta(minutes=3),
            base_time + timedelta(minutes=4),
        ],
    )


@pytest.fixture
def temp_config_file() -> Generator[Path, None, None]:
    """Create a temporary config file for testing."""
    config_data = {
        "detection": {
            "failed_attempt_threshold": 3,
            "time_window_minutes": 5,
            "min_unique_users_for_suspicious": 2,
            "odd_hours_start": 0,
            "odd_hours_end": 6,
        },
        "severity": {
            "attempt_count_weight": 0.4,
            "unique_users_weight": 0.2,
            "velocity_weight": 0.2,
            "odd_hours_weight": 0.1,
            "pattern_weight": 0.1,
            "low_max_score": 0.3,
            "medium_max_score": 0.5,
            "high_max_score": 0.8,
        },
        "patterns": {
            "common_usernames": ["root", "admin", "test"],
            "credential_stuffing_indicators": ["sequential_usernames"],
        },
        "output": {
            "default_format": "json",
            "default_top_offenders": 10,
            "include_raw_details": False,
        },
        "processing": {
            "max_memory_mb": 500,
            "chunk_size": 10000,
            "skip_malformed_lines": True,
            "log_malformed_lines": False,
        },
    }
    with tempfile.NamedTemporaryFile(mode="w", suffix=".yaml", delete=False) as f:
        yaml.dump(config_data, f)
        temp_path = Path(f.name)

    yield temp_path

    # Cleanup
    temp_path.unlink(missing_ok=True)


@pytest.fixture
def temp_log_file() -> Generator[Path, None, None]:
    """Create a temporary log file with test data."""
    log_content = """Jan 15 10:00:00 server01 sshd[1001]: Failed password for root from 192.168.1.100 port 22 ssh2
Jan 15 10:01:00 server01 sshd[1002]: Failed password for admin from 192.168.1.100 port 22 ssh2
Jan 15 10:02:00 server01 sshd[1003]: Failed password for user from 192.168.1.100 port 22 ssh2
Jan 15 10:03:00 server01 sshd[1004]: Accepted password for alice from 192.168.1.50 port 22 ssh2
Jan 15 10:04:00 server01 sshd[1005]: Disconnected from 192.168.1.50 port 22
"""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".log", delete=False) as f:
        f.write(log_content)
        temp_path = Path(f.name)

    yield temp_path

    temp_path.unlink(missing_ok=True)


@pytest.fixture
def gzipped_log_file() -> Generator[Path, None, None]:
    """Create a temporary gzipped log file."""
    import gzip

    log_content = """Jan 15 10:00:00 server01 sshd[1001]: Failed password for root from 10.0.0.1 port 22 ssh2
Jan 15 10:01:00 server01 sshd[1002]: Failed password for admin from 10.0.0.1 port 22 ssh2
Jan 15 10:02:00 server01 sshd[1003]: Failed password for user from 10.0.0.1 port 22 ssh2
Jan 15 10:03:00 server01 sshd[1004]: Failed password for test from 10.0.0.1 port 22 ssh2
Jan 15 10:04:00 server01 sshd[1005]: Failed password for ubuntu from 10.0.0.1 port 22 ssh2
"""
    with tempfile.NamedTemporaryFile(mode="wb", suffix=".log.gz", delete=False) as f:
        with gzip.GzipFile(fileobj=f, mode="wb") as gz:
            gz.write(log_content.encode("utf-8"))
        temp_path = Path(f.name)

    yield temp_path

    temp_path.unlink(missing_ok=True)
