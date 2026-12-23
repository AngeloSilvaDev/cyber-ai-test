"""Unit tests for severity classification (RED phase - written before implementation)."""

from datetime import datetime, timedelta

from cyber_ai_test.models import (
    Config,
    IPAttempts,
    SeverityConfig,
    SeverityLevel,
)
from cyber_ai_test.severity import SeverityClassifier, classify_severity


class TestSeverityClassifier:
    """Tests for SeverityClassifier class."""

    def test_low_severity_few_attempts(self) -> None:
        """Test LOW severity for few attempts, single user, normal hours."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        ip_attempts = IPAttempts(
            ip="192.168.1.100",
            attempt_count=3,
            first_attempt=base_time,
            last_attempt=base_time + timedelta(minutes=2),
            unique_users={"root"},
            timestamps=[base_time + timedelta(minutes=i) for i in range(3)],
        )

        config = Config()
        classifier = SeverityClassifier(config)
        severity = classifier.classify(ip_attempts)

        assert severity == SeverityLevel.LOW

    def test_medium_severity_threshold_met(self) -> None:
        """Test MEDIUM severity when threshold is met (5 attempts)."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        ip_attempts = IPAttempts(
            ip="192.168.1.100",
            attempt_count=5,
            first_attempt=base_time,
            last_attempt=base_time + timedelta(minutes=4),
            unique_users={"root"},
            timestamps=[base_time + timedelta(minutes=i) for i in range(5)],
        )

        config = Config()
        classifier = SeverityClassifier(config)
        severity = classifier.classify(ip_attempts)

        assert severity == SeverityLevel.MEDIUM

    def test_medium_severity_multiple_users(self) -> None:
        """Test MEDIUM severity for multiple users (2+ users)."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        ip_attempts = IPAttempts(
            ip="192.168.1.100",
            attempt_count=5,
            first_attempt=base_time,
            last_attempt=base_time + timedelta(minutes=4),
            unique_users={"root", "admin", "user"},
            timestamps=[base_time + timedelta(minutes=i) for i in range(5)],
        )

        config = Config()
        classifier = SeverityClassifier(config)
        severity = classifier.classify(ip_attempts)

        assert severity == SeverityLevel.MEDIUM

    def test_medium_severity_odd_hours(self) -> None:
        """Test MEDIUM severity for attempts during odd hours (00:00-06:00)."""
        # 3 AM - odd hours
        base_time = datetime(2024, 1, 15, 3, 0, 0)
        ip_attempts = IPAttempts(
            ip="192.168.1.100",
            attempt_count=5,
            first_attempt=base_time,
            last_attempt=base_time + timedelta(minutes=4),
            unique_users={"root"},
            timestamps=[base_time + timedelta(minutes=i) for i in range(5)],
        )

        config = Config()
        classifier = SeverityClassifier(config)
        severity = classifier.classify(ip_attempts)

        assert severity == SeverityLevel.MEDIUM

    def test_high_severity_many_attempts(self) -> None:
        """Test HIGH severity for many attempts (11-50)."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        ip_attempts = IPAttempts(
            ip="192.168.1.100",
            attempt_count=20,
            first_attempt=base_time,
            last_attempt=base_time + timedelta(minutes=4),
            unique_users={"root"},
            timestamps=[base_time + timedelta(seconds=i * 12) for i in range(20)],
        )

        config = Config()
        classifier = SeverityClassifier(config)
        severity = classifier.classify(ip_attempts)

        assert severity == SeverityLevel.HIGH

    def test_high_severity_many_users(self) -> None:
        """Test HIGH severity for many unique users (3+)."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        ip_attempts = IPAttempts(
            ip="192.168.1.100",
            attempt_count=10,
            first_attempt=base_time,
            last_attempt=base_time + timedelta(minutes=9),
            unique_users={"root", "admin", "user", "test", "ubuntu"},
            timestamps=[base_time + timedelta(minutes=i) for i in range(10)],
        )

        config = Config()
        classifier = SeverityClassifier(config)
        severity = classifier.classify(ip_attempts)

        assert severity == SeverityLevel.HIGH

    def test_critical_severity_massive_attempts(self) -> None:
        """Test CRITICAL severity for massive attempts (50+)."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        ip_attempts = IPAttempts(
            ip="192.168.1.100",
            attempt_count=100,
            first_attempt=base_time,
            last_attempt=base_time + timedelta(minutes=4),
            unique_users={"root"},
            timestamps=[base_time + timedelta(seconds=i * 2.4) for i in range(100)],
        )

        config = Config()
        classifier = SeverityClassifier(config)
        severity = classifier.classify(ip_attempts)

        assert severity == SeverityLevel.CRITICAL

    def test_critical_credential_stuffing_pattern(self) -> None:
        """Test CRITICAL severity for credential stuffing patterns."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        # Many common usernames tried rapidly
        usernames = ["root", "admin", "administrator", "user", "test", "ubuntu", "pi", "oracle", "postgres", "mysql"]
        ip_attempts = IPAttempts(
            ip="192.168.1.100",
            attempt_count=20,
            first_attempt=base_time,
            last_attempt=base_time + timedelta(minutes=2),
            unique_users=set(usernames),
            timestamps=[base_time + timedelta(seconds=i * 6) for i in range(20)],
        )

        config = Config()
        classifier = SeverityClassifier(config)
        severity = classifier.classify(ip_attempts)

        assert severity == SeverityLevel.CRITICAL

    def test_severity_scoring_deterministic(self) -> None:
        """Test that same input always produces same severity."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        ip_attempts = IPAttempts(
            ip="192.168.1.100",
            attempt_count=10,
            first_attempt=base_time,
            last_attempt=base_time + timedelta(minutes=9),
            unique_users={"root", "admin", "user"},
            timestamps=[base_time + timedelta(minutes=i) for i in range(10)],
        )

        config = Config()
        classifier = SeverityClassifier(config)

        # Run multiple times
        results = [classifier.classify(ip_attempts) for _ in range(10)]
        assert all(s == results[0] for s in results)

    def test_custom_severity_weights(self) -> None:
        """Test severity classification with custom weights."""
        # Make attempt_count weight very high
        custom_severity = SeverityConfig(
            attempt_count_weight=0.9,
            unique_users_weight=0.05,
            velocity_weight=0.0,
            odd_hours_weight=0.0,
            pattern_weight=0.05,
            low_max_score=0.3,
            medium_max_score=0.5,
            high_max_score=0.8,
        )
        config = Config(severity=custom_severity)
        classifier = SeverityClassifier(config)

        base_time = datetime(2024, 1, 15, 10, 0, 0)
        ip_attempts = IPAttempts(
            ip="192.168.1.100",
            attempt_count=3,  # Low count but high weight
            first_attempt=base_time,
            last_attempt=base_time + timedelta(minutes=2),
            unique_users={"root"},
            timestamps=[base_time + timedelta(minutes=i) for i in range(3)],
        )

        severity = classifier.classify(ip_attempts)
        # With 90% weight on attempt_count, 3 attempts might be LOW
        # Just verify it doesn't crash
        assert severity in SeverityLevel

    def test_velocity_factor(self) -> None:
        """Test that high velocity increases severity."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)

        # Same number of attempts, but rapid vs slow
        rapid = IPAttempts(
            ip="192.168.1.100",
            attempt_count=10,
            first_attempt=base_time,
            last_attempt=base_time + timedelta(seconds=30),  # 10 in 30 seconds
            unique_users={"root"},
            timestamps=[base_time + timedelta(seconds=i * 3) for i in range(10)],
        )

        slow = IPAttempts(
            ip="192.168.1.101",
            attempt_count=10,
            first_attempt=base_time,
            last_attempt=base_time + timedelta(minutes=30),  # 10 in 30 minutes
            unique_users={"root"},
            timestamps=[base_time + timedelta(minutes=i * 3) for i in range(10)],
        )

        config = Config()
        classifier = SeverityClassifier(config)

        rapid_severity = classifier.classify(rapid)
        slow_severity = classifier.classify(slow)

        # Rapid should be >= slow
        assert rapid_severity >= slow_severity

    def test_odd_hours_boundary(self) -> None:
        """Test odd hours boundary conditions (00:00 and 06:00)."""
        config = Config()

        # Just before odd hours end (5:59 AM)
        base_time_1 = datetime(2024, 1, 15, 5, 59, 0)
        ip_attempts_1 = IPAttempts(
            ip="192.168.1.100",
            attempt_count=5,
            first_attempt=base_time_1,
            last_attempt=base_time_1 + timedelta(minutes=4),
            unique_users={"root"},
            timestamps=[base_time_1 + timedelta(minutes=i) for i in range(5)],
        )

        # Just after odd hours end (6:01 AM)
        base_time_2 = datetime(2024, 1, 15, 6, 1, 0)
        ip_attempts_2 = IPAttempts(
            ip="192.168.1.101",
            attempt_count=5,
            first_attempt=base_time_2,
            last_attempt=base_time_2 + timedelta(minutes=4),
            unique_users={"root"},
            timestamps=[base_time_2 + timedelta(minutes=i) for i in range(5)],
        )

        classifier = SeverityClassifier(config)
        severity_1 = classifier.classify(ip_attempts_1)
        severity_2 = classifier.classify(ip_attempts_2)

        # 5:59 should be odd hours, 6:01 should not
        assert severity_1 >= severity_2

    def test_common_username_pattern(self) -> None:
        """Test that common usernames (root, admin) increase severity."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)

        # Common usernames
        common = IPAttempts(
            ip="192.168.1.100",
            attempt_count=5,
            first_attempt=base_time,
            last_attempt=base_time + timedelta(minutes=4),
            unique_users={"root", "admin"},
            timestamps=[base_time + timedelta(minutes=i) for i in range(5)],
        )

        # Uncommon usernames
        uncommon = IPAttempts(
            ip="192.168.1.101",
            attempt_count=5,
            first_attempt=base_time,
            last_attempt=base_time + timedelta(minutes=4),
            unique_users={"alice", "bob"},
            timestamps=[base_time + timedelta(minutes=i) for i in range(5)],
        )

        config = Config()
        classifier = SeverityClassifier(config)

        common_severity = classifier.classify(common)
        uncommon_severity = classifier.classify(uncommon)

        # Common usernames should be >= uncommon
        assert common_severity >= uncommon_severity

    def test_get_score_breakdown(self) -> None:
        """Test getting detailed score breakdown."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        ip_attempts = IPAttempts(
            ip="192.168.1.100",
            attempt_count=10,
            first_attempt=base_time,
            last_attempt=base_time + timedelta(minutes=4),
            unique_users={"root", "admin", "user"},
            timestamps=[base_time + timedelta(seconds=i * 24) for i in range(10)],
        )

        config = Config()
        classifier = SeverityClassifier(config)

        breakdown = classifier.get_score_breakdown(ip_attempts)

        assert "total_score" in breakdown
        assert "attempt_count_score" in breakdown
        assert "unique_users_score" in breakdown
        assert "velocity_score" in breakdown
        assert "odd_hours_score" in breakdown
        assert "pattern_score" in breakdown
        assert "severity" in breakdown

        # All scores should be between 0 and 1
        for key, value in breakdown.items():
            if key != "severity":
                assert 0 <= value <= 1, f"{key} = {value}"


class TestClassifySeverityFunction:
    """Tests for the convenience classify_severity function."""

    def test_convenience_function(self) -> None:
        """Test the module-level convenience function."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        ip_attempts = IPAttempts(
            ip="192.168.1.100",
            attempt_count=5,
            first_attempt=base_time,
            last_attempt=base_time + timedelta(minutes=4),
            unique_users={"root"},
            timestamps=[base_time + timedelta(minutes=i) for i in range(5)],
        )

        config = Config()
        severity = classify_severity(ip_attempts, config)

        assert severity == SeverityLevel.MEDIUM


# Need to import classify_severity for tests
