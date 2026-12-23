"""End-to-end integration tests (RED phase - written before implementation)."""

import json
from datetime import datetime, timedelta

from cyber_ai_test.main import analyze_log_file
from cyber_ai_test.models import Config, SeverityLevel


class TestIntegration:
    """End-to-end integration tests."""

    def test_full_pipeline_synthetic_logs(self, tmp_path) -> None:
        """Test full pipeline with generated test logs."""
        # Create a log with a clear brute force attack
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        log_lines = []

        # Attack: 10 failed attempts from same IP in 5 minutes
        for i in range(10):
            ts = (base_time + timedelta(minutes=i // 2, seconds=(i % 2) * 30)).strftime("%b %d %H:%M:%S")
            log_lines.append(
                f"{ts} server01 sshd[1000]: Failed password for root from 192.168.1.100 port 22 ssh2"
            )

        # Normal traffic: a few successful logins
        for i in range(5):
            ts = (base_time + timedelta(hours=1, minutes=i)).strftime("%b %d %H:%M:%S")
            log_lines.append(
                f"{ts} server01 sshd[2000]: Accepted password for alice from 192.168.1.50 port 22 ssh2"
            )

        log_file = tmp_path / "integration_test.log"
        log_file.write_text("\n".join(log_lines))

        # Run analysis
        report = analyze_log_file(log_file)

        # Verify report structure
        assert "metadata" in report
        assert "summary" in report
        assert "alerts" in report
        assert "top_offenders" in report

        # Verify detection
        assert report["summary"]["total_failed_attempts"] == 10
        assert report["summary"]["unique_ips"] >= 1

        # Should have at least one alert for the brute force
        assert len(report["alerts"]) >= 1
        alert = report["alerts"][0]
        assert alert["ip"] == "192.168.1.100"
        assert alert["severity"] in ("medium", "high", "critical")
        assert alert["attempt_count"] >= 5

    def test_cli_output_json_valid(self, tmp_path) -> None:
        """Test CLI produces valid JSON."""
        log_content = """Jan 15 10:00:00 server01 sshd[1001]: Failed password for root from 192.168.1.100 port 22 ssh2
Jan 15 10:01:00 server01 sshd[1002]: Failed password for admin from 192.168.1.100 port 22 ssh2
Jan 15 10:02:00 server01 sshd[1003]: Failed password for user from 192.168.1.100 port 22 ssh2
Jan 15 10:03:00 server01 sshd[1004]: Failed password for test from 192.168.1.100 port 22 ssh2
Jan 15 10:04:00 server01 sshd[1005]: Failed password for ubuntu from 192.168.1.100 port 22 ssh2
"""
        log_file = tmp_path / "test.log"
        log_file.write_text(log_content)

        # Run via main function
        report = analyze_log_file(log_file)

        # Verify it's valid JSON-serializable
        json_str = json.dumps(report)
        assert len(json_str) > 0

        # Parse back
        parsed = json.loads(json_str)
        assert "metadata" in parsed
        assert "summary" in parsed

    def test_cli_severity_filter(self, tmp_path) -> None:
        """Test --severity HIGH filters out LOW/MEDIUM."""
        # Create log with mix: one LOW (3 attempts), one HIGH (15 attempts)
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        log_lines = []

        # LOW: 3 attempts
        for i in range(3):
            ts = (base_time + timedelta(minutes=i)).strftime("%b %d %H:%M:%S")
            log_lines.append(
                f"{ts} server01 sshd[1000]: Failed password for root from 192.168.1.100 port 22 ssh2"
            )

        # HIGH: 15 attempts from different IP
        for i in range(15):
            ts = (base_time + timedelta(minutes=i // 3)).strftime("%b %d %H:%M:%S")
            log_lines.append(
                f"{ts} server01 sshd[2000]: Failed password for admin from 10.0.0.1 port 22 ssh2"
            )

        log_file = tmp_path / "test.log"
        log_file.write_text("\n".join(log_lines))

        # Analyze with HIGH filter
        report = analyze_log_file(log_file, min_severity=SeverityLevel.HIGH)

        # Should only have HIGH/Critical alerts
        for alert in report["alerts"]:
            assert alert["severity"] in ("high", "critical")

        # Should detect the 15-attempt IP
        ips = {a["ip"] for a in report["alerts"]}
        assert "10.0.0.1" in ips

    def test_cli_top_offenders_limit(self, tmp_path) -> None:
        """Test --top 5 limits output."""
        # Create log with 10 different IPs, each with different attempt counts
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        log_lines = []

        for ip_idx in range(10):
            ip = f"192.168.1.{ip_idx}"
            attempts = ip_idx + 2  # 2 to 11 attempts
            for i in range(attempts):
                ts = (base_time + timedelta(minutes=i)).strftime("%b %d %H:%M:%S")
                log_lines.append(
                    f"{ts} server01 sshd[1000]: Failed password for root from {ip} port 22 ssh2"
                )

        log_file = tmp_path / "test.log"
        log_file.write_text("\n".join(log_lines))

        # Analyze with top=5
        report = analyze_log_file(log_file, top_n=5)

        # Should only have 5 top offenders
        assert len(report["top_offenders"]) == 5

        # Should be sorted by attempts descending
        attempts = [o["attempts"] for o in report["top_offenders"]]
        assert attempts == sorted(attempts, reverse=True)

    def test_config_file_override(self, tmp_path) -> None:
        """Test custom config.yaml changes detection behavior."""
        # Custom config with threshold=3
        config_content = """
detection:
  failed_attempt_threshold: 3
  time_window_minutes: 5
severity:
  attempt_count_weight: 0.5
  unique_users_weight: 0.2
  velocity_weight: 0.15
  odd_hours_weight: 0.1
  pattern_weight: 0.05
  low_max_score: 0.25
  medium_max_score: 0.45
  high_max_score: 0.7
"""
        config_file = tmp_path / "custom.yaml"
        config_file.write_text(config_content)

        # Log with 3 attempts (should trigger with threshold=3)
        log_content = """Jan 15 10:00:00 server01 sshd[1001]: Failed password for root from 192.168.1.100 port 22 ssh2
Jan 15 10:01:00 server01 sshd[1002]: Failed password for admin from 192.168.1.100 port 22 ssh2
Jan 15 10:02:00 server01 sshd[1003]: Failed password for user from 192.168.1.100 port 22 ssh2
"""
        log_file = tmp_path / "test.log"
        log_file.write_text(log_content)

        # Analyze with custom config
        config = Config.from_yaml(config_file)
        report = analyze_log_file(log_file, config=config)

        # With threshold=3, should detect
        assert len(report["alerts"]) >= 1
        assert report["alerts"][0]["ip"] == "192.168.1.100"

    def test_gzipped_log_input(self, tmp_path) -> None:
        """Test can process .gz files directly."""
        import gzip

        log_content = """Jan 15 10:00:00 server01 sshd[1001]: Failed password for root from 192.168.1.100 port 22 ssh2
Jan 15 10:01:00 server01 sshd[1002]: Failed password for admin from 192.168.1.100 port 22 ssh2
Jan 15 10:02:00 server01 sshd[1003]: Failed password for user from 192.168.1.100 port 22 ssh2
Jan 15 10:03:00 server01 sshd[1004]: Failed password for test from 192.168.1.100 port 22 ssh2
Jan 15 10:04:00 server01 sshd[1005]: Failed password for ubuntu from 192.168.1.100 port 22 ssh2
"""
        log_file = tmp_path / "test.log.gz"
        with gzip.open(log_file, "wt") as f:
            f.write(log_content)

        report = analyze_log_file(log_file)

        assert report["summary"]["total_failed_attempts"] == 5
        assert len(report["alerts"]) >= 1

    def test_empty_log_file(self, tmp_path) -> None:
        """Test handles empty log gracefully."""
        log_file = tmp_path / "empty.log"
        log_file.write_text("")

        report = analyze_log_file(log_file)

        assert report["summary"]["total_lines_processed"] == 0
        assert report["summary"]["total_failed_attempts"] == 0
        assert report["alerts"] == []
        assert report["top_offenders"] == []

    def test_no_ssh_entries_in_log(self, tmp_path) -> None:
        """Test handles log with no SSH entries."""
        log_content = """Jan 15 10:00:00 server01 cron[1001]: (root) CMD (run-parts /etc/cron.hourly)
Jan 15 10:01:00 server01 systemd[1]: Started Session 123 of user root.
Jan 15 10:02:00 server01 kernel[1]: [12345.678] Some kernel message
"""
        log_file = tmp_path / "test.log"
        log_file.write_text(log_content)

        report = analyze_log_file(log_file)

        assert report["summary"]["total_failed_attempts"] == 0
        assert report["alerts"] == []

    def test_multiple_attack_patterns(self, tmp_path) -> None:
        """Test detection of multiple attack patterns in one log."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        log_lines = []

        # Attack 1: Brute force on IP 1 (10 attempts in 5 min)
        for i in range(10):
            ts = (base_time + timedelta(minutes=i // 2)).strftime("%b %d %H:%M:%S")
            log_lines.append(
                f"{ts} server01 sshd[1000]: Failed password for root from 192.168.1.100 port 22 ssh2"
            )

        # Attack 2: Credential stuffing on IP 2 (5 users, 1 attempt each in 5 min)
        stuffing_users = ["root", "admin", "user", "test", "ubuntu"]
        for i, user in enumerate(stuffing_users):
            ts = (base_time + timedelta(minutes=30 + i)).strftime("%b %d %H:%M:%S")
            log_lines.append(
                f"{ts} server01 sshd[2000]: Failed password for {user} from 10.0.0.1 port 22 ssh2"
            )

        # Attack 3: Slow brute force on IP 3 (10 attempts in 5 min)
        for i in range(10):
            ts = (base_time + timedelta(hours=1, minutes=i // 2)).strftime("%b %d %H:%M:%S")
            log_lines.append(
                f"{ts} server01 sshd[3000]: Failed password for root from 172.16.0.1 port 22 ssh2"
            )

        log_file = tmp_path / "test.log"
        log_file.write_text("\n".join(log_lines))

        report = analyze_log_file(log_file)

        # Should detect all three IPs
        alert_ips = {a["ip"] for a in report["alerts"]}
        assert "192.168.1.100" in alert_ips
        assert "10.0.0.1" in alert_ips
        assert "172.16.0.1" in alert_ips

        # Should have at least 3 alerts
        assert len(report["alerts"]) >= 3

    def test_successful_login_does_not_trigger_alert(self, tmp_path) -> None:
        """Test that successful logins don't trigger false alerts."""
        log_content = """Jan 15 10:00:00 server01 sshd[1001]: Accepted password for alice from 192.168.1.100 port 22 ssh2
Jan 15 10:01:00 server01 sshd[1002]: Accepted password for bob from 192.168.1.100 port 22 ssh2
Jan 15 10:02:00 server01 sshd[1003]: Accepted password for charlie from 192.168.1.100 port 22 ssh2
"""
        log_file = tmp_path / "test.log"
        log_file.write_text(log_content)

        report = analyze_log_file(log_file)

        # No failed attempts, so no alerts
        assert report["summary"]["total_failed_attempts"] == 0
        assert report["alerts"] == []

    def test_invalid_user_attempts_counted(self, tmp_path) -> None:
        """Test that 'Invalid user' entries are counted as failures."""
        log_content = """Jan 15 10:00:00 server01 sshd[1001]: Invalid user admin from 192.168.1.100 port 22
Jan 15 10:01:00 server01 sshd[1002]: Invalid user test from 192.168.1.100 port 22
Jan 15 10:02:00 server01 sshd[1003]: Invalid user ubuntu from 192.168.1.100 port 22
Jan 15 10:03:00 server01 sshd[1004]: Invalid user oracle from 192.168.1.100 port 22
Jan 15 10:04:00 server01 sshd[1005]: Invalid user postgres from 192.168.1.100 port 22
"""
        log_file = tmp_path / "test.log"
        log_file.write_text(log_content)

        report = analyze_log_file(log_file)

        assert report["summary"]["total_failed_attempts"] == 5
        assert len(report["alerts"]) >= 1
        assert report["alerts"][0]["ip"] == "192.168.1.100"

    def test_ipv6_addresses_handled(self, tmp_path) -> None:
        """Test IPv6 addresses are handled correctly."""
        log_content = """Jan 15 10:00:00 server01 sshd[1001]: Failed password for root from ::1 port 22 ssh2
Jan 15 10:01:00 server01 sshd[1002]: Failed password for admin from ::1 port 22 ssh2
Jan 15 10:02:00 server01 sshd[1003]: Failed password for user from ::1 port 22 ssh2
Jan 15 10:03:00 server01 sshd[1004]: Failed password for test from ::1 port 22 ssh2
Jan 15 10:04:00 server01 sshd[1005]: Failed password for ubuntu from ::1 port 22 ssh2
"""
        log_file = tmp_path / "test.log"
        log_file.write_text(log_content)

        report = analyze_log_file(log_file)

        assert report["summary"]["total_failed_attempts"] == 5
        assert len(report["alerts"]) >= 1
        assert report["alerts"][0]["ip"] == "::1"


# Need to import analyze_log_file for tests
