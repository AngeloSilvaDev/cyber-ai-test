"""Brute force detector for cyber-ai-test."""

from collections import defaultdict
from collections.abc import Iterable
from datetime import timedelta

from cyber_ai_test.models import (
    Config,
    EventType,
    IPAttempts,
    LogEntry,
)


class BruteForceDetector:
    """Detects brute force attacks from SSH log entries."""

    # Event types that count as failed attempts
    FAILED_EVENT_TYPES = {
        EventType.FAILED_PASSWORD,
        EventType.INVALID_USER,
    }

    # Event types that reset the counter for an IP
    SUCCESS_EVENT_TYPES = {
        EventType.ACCEPTED_PASSWORD,
    }

    def __init__(self, config: Config):
        """
        Initialize detector with configuration.

        Args:
            config: Application configuration containing detection settings.
        """
        self.config = config
        self.threshold = config.detection.failed_attempt_threshold
        self.time_window = timedelta(minutes=config.detection.time_window_minutes)

    def detect(self, entries: Iterable[LogEntry]) -> list[IPAttempts]:
        """
        Detect brute force attempts in log entries.

        Uses a sliding window algorithm to find IPs with too many failed attempts
        within the configured time window.

        Args:
            entries: Iterable of parsed log entries.

        Returns:
            List of IPAttempts for IPs that exceeded the threshold.
        """
        return self.analyze(entries)[0]

    def analyze(self, entries: Iterable[LogEntry]) -> tuple[list[IPAttempts], int]:
        """Return peak windows and the number of normalized failures."""
        grouped: dict[str, list[LogEntry]] = defaultdict(list)
        for entry in entries:
            if entry.event_type in self.FAILED_EVENT_TYPES | self.SUCCESS_EVENT_TYPES:
                grouped[entry.ip].append(entry)

        results = []
        total = 0
        for ip, events in grouped.items():
            events.sort(key=lambda e: e.timestamp)
            attempts = self._normalize(events)
            total += sum(e.event_type in self.FAILED_EVENT_TYPES for e in attempts)
            peak = self._analyze_ip_attempts(ip, attempts)
            if peak:
                results.append(peak)
        results.sort(key=lambda peak: peak.first_attempt)
        return results, total

    def _normalize(self, entries: list[LogEntry]) -> list[LogEntry]:
        """Merge paired sshd records using host, process, user and port."""
        normalized: list[LogEntry] = []
        pending: dict[tuple[str, str, int | None], LogEntry] = {}
        for entry in entries:
            if entry.origin:
                channel = (entry.origin, entry.username, entry.source_port)
                if entry.event_type == EventType.INVALID_USER:
                    pending[channel] = entry
                elif entry.event_type == EventType.FAILED_PASSWORD:
                    prior = pending.pop(channel, None)
                    if (prior and entry.raw_message.startswith("Failed password for invalid user ")
                            and entry.timestamp - prior.timestamp <= timedelta(seconds=5)):
                        continue
            if entry.event_type in self.SUCCESS_EVENT_TYPES:
                pending.clear()
            normalized.append(entry)
        return normalized

    def _analyze_ip_attempts(self, ip: str, attempts: list[LogEntry]) -> IPAttempts | None:
        """Find the earliest maximum inclusive window in one linear pass."""
        start = best_start = best_end = 0
        for end, attempt in enumerate(attempts):
            if attempt.event_type in self.SUCCESS_EVENT_TYPES:
                start = end + 1
                continue
            while attempt.timestamp - attempts[start].timestamp > self.time_window:
                start += 1
            if end + 1 - start > best_end - best_start:
                best_start, best_end = start, end + 1

        if best_end - best_start < self.threshold:
            return None
        peak = attempts[best_start:best_end]
        return IPAttempts(
            ip=ip,
            attempt_count=len(peak),
            first_attempt=peak[0].timestamp,
            last_attempt=peak[-1].timestamp,
            unique_users={e.username for e in peak},
            timestamps=[e.timestamp for e in peak],
        )


def detect_brute_force(entries: Iterable[LogEntry], config: Config) -> list[IPAttempts]:
    """
    Convenience function to detect brute force attacks.

    Args:
        entries: Iterable of parsed log entries.
        config: Application configuration.

    Returns:
        List of IPAttempts for IPs that exceeded the threshold.
    """
    detector = BruteForceDetector(config)
    return detector.detect(entries)
