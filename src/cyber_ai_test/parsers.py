"""SSH log parser for cyber-ai-test."""

import gzip
import re
from collections.abc import Generator, Iterable
from datetime import datetime
from ipaddress import ip_address
from pathlib import Path

from cyber_ai_test.models import EventType, LogEntry


class ParseError(Exception):
    """Exception raised when log parsing fails."""

    def __init__(self, message: str, line: str | None = None, line_number: int | None = None):
        super().__init__(message)
        self.line = line
        self.line_number = line_number


class SSHLogParser:
    """Parser for SSH auth.log format."""

    # Regex patterns for different SSH log formats
    PATTERNS = [
        # Failed password for user from IP port N ssh2
        (
            re.compile(
                r"Failed password for (?:invalid user )?(\S+) from (\S+) port (?P<port>[0-9]+) ssh2"
            ),
            EventType.FAILED_PASSWORD,
        ),
        # Invalid user X from IP port N
        (
            re.compile(r"Invalid user (\S+) from (\S+) port (?P<port>[0-9]+)"),
            EventType.INVALID_USER,
        ),
        # Accepted password for user from IP port N ssh2
        (
            re.compile(r"Accepted password for (\S+) from (\S+) port (?P<port>[0-9]+) ssh2"),
            EventType.ACCEPTED_PASSWORD,
        ),
        # Connection closed by IP port N
        (
            re.compile(r"Connection closed by (\S+) port (?P<port>[0-9]+)"),
            EventType.CONNECTION_CLOSED,
        ),
        # Disconnected from IP port N
        (
            re.compile(r"Disconnected from (\S+) port (?P<port>[0-9]+)"),
            EventType.DISCONNECTED,
        ),
    ]

    # Syslog timestamp pattern: "Jan 15 10:23:45"
    TIMESTAMP_PATTERN = re.compile(r"^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})")

    def __init__(self, skip_malformed: bool = True, year: int | None = None):
        """
        Initialize parser.

        Args:
            skip_malformed: If True, skip malformed lines. If False, raise ParseError.
            year: Year to use for timestamps (default: current year).
        """
        self.skip_malformed = skip_malformed
        self.year = year or datetime.now().year

    def parse_line(self, line: str, line_number: int = 0) -> LogEntry | None:
        """
        Parse a single log line.

        Args:
            line: The log line to parse.
            line_number: Line number for error reporting.

        Returns:
            Parsed LogEntry or None if skipped.

        Raises:
            ParseError: If skip_malformed is False and line cannot be parsed.
        """
        line = line.strip()
        if not line:
            return None

        # Extract timestamp
        timestamp_match = self.TIMESTAMP_PATTERN.match(line)
        if not timestamp_match:
            if self.skip_malformed:
                return None
            raise ParseError(
                "No valid timestamp found",
                line=line,
                line_number=line_number,
            )

        timestamp_str = timestamp_match.group(1)
        try:
            # Parse timestamp without year, then add year
            dt = datetime.strptime(f"{self.year} {timestamp_str}", "%Y %b %d %H:%M:%S")
        except ValueError as e:
            if self.skip_malformed:
                return None
            raise ParseError(
                f"Failed to parse timestamp: {e}",
                line=line,
                line_number=line_number,
            ) from e

        # Remove timestamp and hostname/process prefix
        # Format: "Jan 15 10:23:45 hostname sshd[12345]: message"
        remaining = line[timestamp_match.end():].strip()
        # Skip hostname and process
        parts = remaining.split(maxsplit=2)
        if len(parts) < 3:
            if self.skip_malformed:
                return None
            raise ParseError(
                "Invalid log format: missing message",
                line=line,
                line_number=line_number,
            )
        if not re.fullmatch(r"sshd(?:-session)?(?:\[\d+\])?:", parts[1]):
            if self.skip_malformed:
                return None
            raise ParseError("Unexpected process", line=line, line_number=line_number)
        message = parts[2]

        # Try to match known patterns
        for pattern, event_type in self.PATTERNS:
            match = pattern.match(message)
            if match:
                groups = match.groups()
                if event_type in (
                    EventType.FAILED_PASSWORD,
                    EventType.INVALID_USER,
                    EventType.ACCEPTED_PASSWORD,
                ):
                    username = groups[0]
                    ip = groups[1]
                elif event_type in (EventType.CONNECTION_CLOSED, EventType.DISCONNECTED):
                    ip = groups[0]
                    username = "unknown"
                else:
                    continue

                try:
                    return LogEntry(
                        timestamp=dt,
                        ip=str(ip_address(ip)),
                        username=username,
                        event_type=event_type,
                        raw_message=message,
                        origin=f"{parts[0]} {parts[1]}",
                        source_port=int(match["port"]),
                    )
                except ValueError as error:
                    if self.skip_malformed:
                        return None
                    raise ParseError("Invalid SSH fields", line=line, line_number=line_number) from error

        # Unknown event type
        if self.skip_malformed:
            return None
        raise ParseError(
            f"Unknown event type in message: {message[:100]}",
            line=line,
            line_number=line_number,
        )

    def parse_lines(self, lines: Iterable[str]) -> Generator[LogEntry, None, None]:
        """
        Parse multiple log lines.

        Args:
            lines: Iterable of log lines.

        Yields:
            Parsed LogEntry objects.
        """
        for i, line in enumerate(lines, 1):
            entry = self.parse_line(line, line_number=i)
            if entry is not None:
                yield entry

    def parse_file(self, path: Path) -> Generator[LogEntry, None, None]:
        """
        Parse a log file (regular or gzipped).

        Args:
            path: Path to log file.

        Yields:
            Parsed LogEntry objects.

        Raises:
            FileNotFoundError: If file does not exist.
        """
        if not path.exists():
            raise FileNotFoundError(f"Log file not found: {path}")

        if path.suffix == ".gz":
            opener = gzip.open
            mode = "rt"
        else:
            opener = open
            mode = "r"

        with opener(path, mode, encoding="utf-8", errors="replace") as f:
            for i, line in enumerate(f, 1):
                entry = self.parse_line(line, line_number=i)
                if entry is not None:
                    yield entry


def parse_log_file(path: Path, skip_malformed: bool = True) -> Generator[LogEntry, None, None]:
    """
    Convenience function to parse a log file.

    Args:
        path: Path to log file.
        skip_malformed: Whether to skip malformed lines.

    Yields:
        Parsed LogEntry objects.
    """
    parser = SSHLogParser(skip_malformed=skip_malformed)
    yield from parser.parse_file(path)
