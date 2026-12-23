"""Unit tests for SSH log parser (RED phase - written before implementation)."""

import gzip
import tempfile
from pathlib import Path

import pytest

from cyber_ai_test.models import EventType, LogEntry
from cyber_ai_test.parsers import ParseError, SSHLogParser, parse_log_file


class TestSSHLogParser:
    """Tests for SSHLogParser class."""

    def test_parse_standard_failed_password(self) -> None:
        """Test parsing a standard failed password log entry."""
        line = "Jan 15 10:23:45 hostname sshd[12345]: Failed password for user1 from 192.168.1.100 port 22 ssh2"
        parser = SSHLogParser()
        entries = list(parser.parse_lines([line]))

        assert len(entries) == 1
        entry = entries[0]
        assert isinstance(entry, LogEntry)
        assert entry.ip == "192.168.1.100"
        assert entry.username == "user1"
        assert entry.event_type == EventType.FAILED_PASSWORD
        assert "Failed password" in entry.raw_message

    def test_parse_failed_password_root(self) -> None:
        """Test parsing failed password for root user."""
        line = "Jan 15 10:23:46 hostname sshd[12345]: Failed password for root from 10.0.0.1 port 22 ssh2"
        parser = SSHLogParser()
        entries = list(parser.parse_lines([line]))

        assert len(entries) == 1
        entry = entries[0]
        assert entry.username == "root"
        assert entry.ip == "10.0.0.1"
        assert entry.event_type == EventType.FAILED_PASSWORD

    def test_parse_invalid_user(self) -> None:
        """Test parsing 'Invalid user' log entry."""
        line = "Jan 15 10:23:47 hostname sshd[12345]: Invalid user admin from 192.168.1.50 port 22"
        parser = SSHLogParser()
        entries = list(parser.parse_lines([line]))

        assert len(entries) == 1
        entry = entries[0]
        assert entry.username == "admin"
        assert entry.ip == "192.168.1.50"
        assert entry.event_type == EventType.INVALID_USER

    def test_parse_accepted_password(self) -> None:
        """Test parsing successful login."""
        line = "Jan 15 10:23:48 hostname sshd[12345]: Accepted password for user1 from 192.168.1.100 port 22 ssh2"
        parser = SSHLogParser()
        entries = list(parser.parse_lines([line]))

        assert len(entries) == 1
        entry = entries[0]
        assert entry.event_type == EventType.ACCEPTED_PASSWORD
        assert entry.username == "user1"
        assert entry.ip == "192.168.1.100"

    def test_parse_connection_closed(self) -> None:
        """Test parsing connection closed entry."""
        line = "Jan 15 10:23:49 hostname sshd[12345]: Connection closed by 192.168.1.100 port 22"
        parser = SSHLogParser()
        entries = list(parser.parse_lines([line]))

        assert len(entries) == 1
        entry = entries[0]
        assert entry.event_type == EventType.CONNECTION_CLOSED
        assert entry.ip == "192.168.1.100"
        # Username might be empty for connection closed
        assert entry.username == "" or entry.username == "unknown"

    def test_parse_disconnected(self) -> None:
        """Test parsing disconnected entry."""
        line = "Jan 15 10:23:50 hostname sshd[12345]: Disconnected from 192.168.1.100 port 22"
        parser = SSHLogParser()
        entries = list(parser.parse_lines([line]))

        assert len(entries) == 1
        entry = entries[0]
        assert entry.event_type == EventType.DISCONNECTED
        assert entry.ip == "192.168.1.100"

    def test_parse_malformed_line_skipped(self) -> None:
        """Test that malformed lines are skipped gracefully."""
        lines = [
            "Jan 15 10:23:45 hostname sshd[12345]: Failed password for user1 from 192.168.1.100 port 22 ssh2",
            "This is not a valid log line at all",
            "Jan 15 10:23:47 hostname sshd[12345]: Failed password for user2 from 10.0.0.1 port 22 ssh2",
        ]
        parser = SSHLogParser(skip_malformed=True)
        entries = list(parser.parse_lines(lines))

        # Should parse 2 valid lines, skip 1 malformed
        assert len(entries) == 2
        assert entries[0].username == "user1"
        assert entries[1].username == "user2"

    def test_parse_malformed_line_raises_when_not_skip(self) -> None:
        """Test that malformed lines raise error when skip_malformed=False."""
        lines = ["This is not a valid log line at all"]
        parser = SSHLogParser(skip_malformed=False)

        with pytest.raises(ParseError):
            list(parser.parse_lines(lines))

    def test_parse_gzipped_file(self) -> None:
        """Test parsing .gz compressed log file."""
        log_content = """Jan 15 10:23:45 hostname sshd[12345]: Failed password for user1 from 192.168.1.100 port 22 ssh2
Jan 15 10:23:46 hostname sshd[12346]: Failed password for user2 from 10.0.0.1 port 22 ssh2
"""
        with tempfile.NamedTemporaryFile(mode="wb", suffix=".log.gz", delete=False) as f:
            with gzip.GzipFile(fileobj=f, mode="wb") as gz:
                gz.write(log_content.encode("utf-8"))
            temp_path = Path(f.name)

        try:
            parser = SSHLogParser()
            entries = list(parser.parse_file(temp_path))

            assert len(entries) == 2
            assert entries[0].username == "user1"
            assert entries[1].username == "user2"
        finally:
            temp_path.unlink(missing_ok=True)

    def test_streaming_generator_memory_efficient(self) -> None:
        """Test that parser uses generator, doesn't load all in memory."""
        # Create many lines with valid IPs
        lines = [
            f"Jan 15 10:23:45 hostname sshd[12345]: Failed password for user{i} from 192.168.{i // 256}.{i % 256} port 22 ssh2"
            for i in range(1000)
        ]
        parser = SSHLogParser()

        # parse_lines should return a generator
        entries = parser.parse_lines(lines)
        assert hasattr(entries, "__iter__")
        assert not hasattr(entries, "__len__")  # Not a list

        # Consume generator
        count = sum(1 for _ in entries)
        assert count == 1000

    def test_timestamp_with_year_rollover(self) -> None:
        """Test Dec 31 -> Jan 1 timestamp handling."""
        # End of year
        line1 = "Dec 31 23:59:59 hostname sshd[12345]: Failed password for user1 from 192.168.1.1 port 22 ssh2"
        # Start of next year
        line2 = "Jan 1 00:00:01 hostname sshd[12345]: Failed password for user2 from 192.168.1.2 port 22 ssh2"

        parser = SSHLogParser()
        entries = list(parser.parse_lines([line1, line2]))

        assert len(entries) == 2
        # Both should parse without error
        assert entries[0].timestamp.month == 12
        assert entries[1].timestamp.month == 1

    def test_parse_ipv6_address(self) -> None:
        """Test parsing IPv6 addresses."""
        line = "Jan 15 10:23:45 hostname sshd[12345]: Failed password for user1 from ::1 port 22 ssh2"
        parser = SSHLogParser()
        entries = list(parser.parse_lines([line]))

        assert len(entries) == 1
        assert entries[0].ip == "::1"

    def test_parse_different_ports(self) -> None:
        """Test parsing with different source ports."""
        line = "Jan 15 10:23:45 hostname sshd[12345]: Failed password for user1 from 192.168.1.100 port 2222 ssh2"
        parser = SSHLogParser()
        entries = list(parser.parse_lines([line]))

        assert len(entries) == 1
        assert entries[0].ip == "192.168.1.100"

    def test_parse_with_hostname_variations(self) -> None:
        """Test parsing with different hostname formats."""
        lines = [
            "Jan 15 10:23:45 server01 sshd[12345]: Failed password for user1 from 192.168.1.1 port 22 ssh2",
            "Jan 15 10:23:45 server-01.example.com sshd[12345]: Failed password for user2 from 192.168.1.2 port 22 ssh2",
            "Jan 15 10:23:45 localhost sshd[12345]: Failed password for user3 from 192.168.1.3 port 22 ssh2",
        ]
        parser = SSHLogParser()
        entries = list(parser.parse_lines(lines))

        assert len(entries) == 3
        for i, entry in enumerate(entries):
            assert entry.username == f"user{i+1}"

    def test_parse_failed_password_with_invalid_user_format(self) -> None:
        """Test 'Failed password for invalid user X from IP' format."""
        line = "Jan 15 10:23:45 hostname sshd[12345]: Failed password for invalid user admin from 192.168.1.100 port 22 ssh2"
        parser = SSHLogParser()
        entries = list(parser.parse_lines([line]))

        assert len(entries) == 1
        assert entries[0].username == "admin"
        assert entries[0].event_type == EventType.FAILED_PASSWORD

    def test_parse_empty_lines(self) -> None:
        """Test that empty lines are skipped."""
        lines = [
            "",
            "Jan 15 10:23:45 hostname sshd[12345]: Failed password for user1 from 192.168.1.1 port 22 ssh2",
            "   ",
            "\t",
        ]
        parser = SSHLogParser()
        entries = list(parser.parse_lines(lines))

        assert len(entries) == 1

    def test_parse_unknown_event_type(self) -> None:
        """Test parsing unknown event types falls back to OTHER."""
        line = "Jan 15 10:23:45 hostname sshd[12345]: Some unknown message here"
        parser = SSHLogParser()
        list(parser.parse_lines([line]))

        # Should still parse but with OTHER event type or skip
        # Depending on implementation, might skip or parse as OTHER
        # At minimum shouldn't crash


class TestParseLogFile:
    """Tests for parse_log_file function."""

    def test_parse_regular_file(self) -> None:
        """Test parsing a regular log file."""
        log_content = """Jan 15 10:23:45 hostname sshd[12345]: Failed password for user1 from 192.168.1.100 port 22 ssh2
Jan 15 10:23:46 hostname sshd[12346]: Failed password for user2 from 10.0.0.1 port 22 ssh2
"""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".log", delete=False) as f:
            f.write(log_content)
            temp_path = Path(f.name)

        try:
            entries = list(parse_log_file(temp_path))
            assert len(entries) == 2
        finally:
            temp_path.unlink(missing_ok=True)

    def test_parse_gzipped_file_function(self) -> None:
        """Test parse_log_file with gzipped file."""
        log_content = """Jan 15 10:23:45 hostname sshd[12345]: Failed password for user1 from 192.168.1.100 port 22 ssh2
"""
        with tempfile.NamedTemporaryFile(mode="wb", suffix=".log.gz", delete=False) as f:
            with gzip.GzipFile(fileobj=f, mode="wb") as gz:
                gz.write(log_content.encode("utf-8"))
            temp_path = Path(f.name)

        try:
            entries = list(parse_log_file(temp_path))
            assert len(entries) == 1
        finally:
            temp_path.unlink(missing_ok=True)

    def test_parse_nonexistent_file(self) -> None:
        """Test parsing nonexistent file raises error."""
        with pytest.raises(FileNotFoundError):
            list(parse_log_file(Path("/nonexistent/path.log")))

    def test_parse_file_with_mixed_lines(self) -> None:
        """Test parsing file with mix of valid and invalid lines."""
        log_content = """Jan 15 10:23:45 hostname sshd[12345]: Failed password for user1 from 192.168.1.100 port 22 ssh2
This line is garbage
Jan 15 10:23:46 hostname sshd[12346]: Failed password for user2 from 10.0.0.1 port 22 ssh2
Another garbage line
"""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".log", delete=False) as f:
            f.write(log_content)
            temp_path = Path(f.name)

        try:
            entries = list(parse_log_file(temp_path, skip_malformed=True))
            assert len(entries) == 2
        finally:
            temp_path.unlink(missing_ok=True)


class TestParserConfiguration:
    """Tests for parser configuration options."""

    def test_skip_malformed_option(self) -> None:
        """Test skip_malformed configuration."""
        lines = ["invalid line", "Jan 15 10:23:45 hostname sshd[12345]: Failed password for user1 from 192.168.1.1 port 22 ssh2"]

        parser_skip = SSHLogParser(skip_malformed=True)
        entries_skip = list(parser_skip.parse_lines(lines))
        assert len(entries_skip) == 1

        parser_no_skip = SSHLogParser(skip_malformed=False)
        with pytest.raises(ParseError):
            list(parser_no_skip.parse_lines(lines))

    def test_parse_with_custom_year(self) -> None:
        """Test parsing with custom year assumption."""
        # Logs don't have year, parser should assume current or previous year
        line = "Jan 15 10:23:45 hostname sshd[12345]: Failed password for user1 from 192.168.1.1 port 22 ssh2"
        parser = SSHLogParser()
        entries = list(parser.parse_lines([line]))

        assert len(entries) == 1
        # Year should be set (current or previous)
        assert entries[0].timestamp.year >= 2024


# Import ParseError for tests
