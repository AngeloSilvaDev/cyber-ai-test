"""Integration tests for CLI interface (RED phase - written before implementation)."""

import json

from click.testing import CliRunner

from cyber_ai_test.cli import main


class TestCLI:
    """Tests for CLI interface."""

    def test_cli_help(self) -> None:
        """Test --help shows usage."""
        runner = CliRunner()
        result = runner.invoke(main, ["--help"])

        assert result.exit_code == 0
        assert "Cyber-AI-Test" in result.output
        assert "--config" in result.output
        assert "--output" in result.output
        assert "--format" in result.output
        assert "--severity" in result.output
        assert "--top" in result.output

    def test_cli_version(self) -> None:
        """Test --version shows version."""
        runner = CliRunner()
        result = runner.invoke(main, ["--version"])

        assert result.exit_code == 0
        assert "0.1.0" in result.output

    def test_cli_missing_log_file(self) -> None:
        """Test error when log file argument is missing."""
        runner = CliRunner()
        result = runner.invoke(main, [])

        assert result.exit_code != 0
        assert "Missing argument" in result.output or "Usage:" in result.output

    def test_cli_nonexistent_log_file(self) -> None:
        """Test error when log file doesn't exist."""
        runner = CliRunner()
        result = runner.invoke(main, ["/nonexistent/path.log"])

        assert result.exit_code != 0
        assert "not found" in result.output.lower() or "does not exist" in result.output.lower()

    def test_cli_basic_analysis(self, tmp_path) -> None:
        """Test basic analysis with synthetic log."""
        # Create test log
        log_content = """Jan 15 10:00:00 server01 sshd[1001]: Failed password for root from 192.168.1.100 port 22 ssh2
Jan 15 10:01:00 server01 sshd[1002]: Failed password for admin from 192.168.1.100 port 22 ssh2
Jan 15 10:02:00 server01 sshd[1003]: Failed password for user from 192.168.1.100 port 22 ssh2
Jan 15 10:03:00 server01 sshd[1004]: Failed password for test from 192.168.1.100 port 22 ssh2
Jan 15 10:04:00 server01 sshd[1005]: Failed password for ubuntu from 192.168.1.100 port 22 ssh2
"""
        log_file = tmp_path / "test.log"
        log_file.write_text(log_content)

        runner = CliRunner()
        result = runner.invoke(main, [str(log_file)])

        assert result.exit_code == 0
        # Should output valid JSON
        data = json.loads(result.output)
        assert "metadata" in data
        assert "summary" in data
        assert "alerts" in data
        assert "top_offenders" in data

    def test_cli_output_to_file(self, tmp_path) -> None:
        """Test --output writes to file."""
        log_content = """Jan 15 10:00:00 server01 sshd[1001]: Failed password for root from 192.168.1.100 port 22 ssh2
Jan 15 10:01:00 server01 sshd[1002]: Failed password for admin from 192.168.1.100 port 22 ssh2
Jan 15 10:02:00 server01 sshd[1003]: Failed password for user from 192.168.1.100 port 22 ssh2
Jan 15 10:03:00 server01 sshd[1004]: Failed password for test from 192.168.1.100 port 22 ssh2
Jan 15 10:04:00 server01 sshd[1005]: Failed password for ubuntu from 192.168.1.100 port 22 ssh2
"""
        log_file = tmp_path / "test.log"
        log_file.write_text(log_content)

        output_file = tmp_path / "report.json"
        runner = CliRunner()
        result = runner.invoke(main, [str(log_file), "--output", str(output_file)])

        assert result.exit_code == 0
        assert output_file.exists()
        data = json.loads(output_file.read_text())
        assert "metadata" in data

    def test_cli_pretty_format(self, tmp_path) -> None:
        """Test --format json-pretty produces indented output."""
        log_content = """Jan 15 10:00:00 server01 sshd[1001]: Failed password for root from 192.168.1.100 port 22 ssh2
"""
        log_file = tmp_path / "test.log"
        log_file.write_text(log_content)

        runner = CliRunner()
        result = runner.invoke(main, [str(log_file), "--format", "json-pretty"])

        assert result.exit_code == 0
        # Pretty output should have newlines and indentation
        assert "\n" in result.output
        assert "  " in result.output

    def test_cli_compact_format(self, tmp_path) -> None:
        """Test --format json produces compact output."""
        log_content = """Jan 15 10:00:00 server01 sshd[1001]: Failed password for root from 192.168.1.100 port 22 ssh2
"""
        log_file = tmp_path / "test.log"
        log_file.write_text(log_content)

        runner = CliRunner()
        result = runner.invoke(main, [str(log_file), "--format", "json"])

        assert result.exit_code == 0
        # Compact output should be single line
        assert result.output.count("\n") <= 1

    def test_cli_severity_filter(self, tmp_path) -> None:
        """Test --severity filters alerts."""
        # Create log with mix of low and high severity
        log_content = (
            "Jan 15 10:00:00 server01 sshd[1001]: Failed password for root from 192.168.1.100 port 22 ssh2\n" * 3 +  # 3 attempts = LOW
            "Jan 15 10:00:00 server01 sshd[1002]: Failed password for root from 10.0.0.1 port 22 ssh2\n" * 10  # 10 attempts = HIGH
        )
        log_file = tmp_path / "test.log"
        log_file.write_text(log_content)

        runner = CliRunner()
        # Only show HIGH and above
        result = runner.invoke(main, [str(log_file), "--severity", "HIGH"])

        assert result.exit_code == 0
        data = json.loads(result.output)
        # Should only have the HIGH severity alert
        for alert in data["alerts"]:
            assert alert["severity"] in ("high", "critical")

    def test_cli_top_offenders_limit(self, tmp_path) -> None:
        """Test --top limits number of top offenders."""
        # Create log with many IPs
        log_content = ""
        for i in range(15):
            ip = f"192.168.1.{i}"
            log_content += f"Jan 15 10:00:00 server01 sshd[1001]: Failed password for root from {ip} port 22 ssh2\n" * (i + 1)

        log_file = tmp_path / "test.log"
        log_file.write_text(log_content)

        runner = CliRunner()
        result = runner.invoke(main, [str(log_file), "--top", "5"])

        assert result.exit_code == 0
        data = json.loads(result.output)
        assert len(data["top_offenders"]) == 5

    def test_cli_custom_config(self, tmp_path) -> None:
        """Test --config uses custom configuration."""
        # Create custom config with lower threshold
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

        runner = CliRunner()
        result = runner.invoke(main, [str(log_file), "--config", str(config_file)])

        assert result.exit_code == 0
        data = json.loads(result.output)
        # With threshold=3, should detect
        assert len(data["alerts"]) >= 1

    def test_cli_gzipped_log(self, tmp_path) -> None:
        """Test CLI can process gzipped log files."""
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

        runner = CliRunner()
        result = runner.invoke(main, [str(log_file)])

        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["summary"]["total_failed_attempts"] == 5

    def test_cli_verbose_flag(self, tmp_path) -> None:
        """Test --verbose enables verbose logging."""
        log_content = """Jan 15 10:00:00 server01 sshd[1001]: Failed password for root from 192.168.1.100 port 22 ssh2
"""
        log_file = tmp_path / "test.log"
        log_file.write_text(log_content)

        runner = CliRunner()
        result = runner.invoke(main, [str(log_file), "--verbose"])

        assert result.exit_code == 0
        # Should still produce valid JSON
        data = json.loads(result.output)
        assert "metadata" in data

    def test_cli_invalid_severity(self, tmp_path) -> None:
        """Test error on invalid severity value."""
        log_content = """Jan 15 10:00:00 server01 sshd[1001]: Failed password for root from 192.168.1.100 port 22 ssh2
"""
        log_file = tmp_path / "test.log"
        log_file.write_text(log_content)

        runner = CliRunner()
        result = runner.invoke(main, [str(log_file), "--severity", "INVALID"])

        assert result.exit_code != 0
        assert "invalid" in result.output.lower() or "error" in result.output.lower()

    def test_cli_invalid_format(self, tmp_path) -> None:
        """Test error on invalid format value."""
        log_content = """Jan 15 10:00:00 server01 sshd[1001]: Failed password for root from 192.168.1.100 port 22 ssh2
"""
        log_file = tmp_path / "test.log"
        log_file.write_text(log_content)

        runner = CliRunner()
        result = runner.invoke(main, [str(log_file), "--format", "xml"])

        assert result.exit_code != 0

    def test_cli_empty_log_file(self, tmp_path) -> None:
        """Test handling of empty log file."""
        log_file = tmp_path / "empty.log"
        log_file.write_text("")

        runner = CliRunner()
        result = runner.invoke(main, [str(log_file)])

        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["summary"]["total_lines_processed"] == 0
        assert data["alerts"] == []

    def test_cli_no_ssh_entries(self, tmp_path) -> None:
        """Test handling of log with no SSH entries."""
        log_content = """Jan 15 10:00:00 server01 cron[1001]: (root) CMD (run-parts /etc/cron.hourly)
Jan 15 10:01:00 server01 systemd[1]: Started Session 123 of user root.
"""
        log_file = tmp_path / "test.log"
        log_file.write_text(log_content)

        runner = CliRunner()
        result = runner.invoke(main, [str(log_file)])

        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["summary"]["total_failed_attempts"] == 0
        assert data["alerts"] == []


class TestCLIConfigValidation:
    """Tests for CLI config validation."""

    def test_cli_config_file_not_found(self, tmp_path) -> None:
        """Test error when config file doesn't exist."""
        log_file = tmp_path / "test.log"
        log_file.write_text("test")

        runner = CliRunner()
        result = runner.invoke(main, [str(log_file), "--config", "/nonexistent/config.yaml"])

        assert result.exit_code != 0
        assert "not found" in result.output.lower() or "does not exist" in result.output.lower()

    def test_cli_invalid_config_yaml(self, tmp_path) -> None:
        """Test error on invalid YAML config."""
        log_file = tmp_path / "test.log"
        log_file.write_text("test")

        config_file = tmp_path / "bad.yaml"
        config_file.write_text("invalid: yaml: content: [")

        runner = CliRunner()
        result = runner.invoke(main, [str(log_file), "--config", str(config_file)])

        assert result.exit_code != 0


# Need to import CliRunner for tests
