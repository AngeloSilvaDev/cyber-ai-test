"""Severity classification for cyber-ai-test."""

from datetime import datetime

from cyber_ai_test.models import (
    Alert,
    Config,
    IPAttempts,
    SeverityLevel,
)


class SeverityClassifier:
    """Classifies severity of detected brute force attempts."""

    # Common usernames that indicate higher risk
    COMMON_USERNAMES = {
        "root", "admin", "administrator", "user", "test", "ubuntu",
        "pi", "oracle", "postgres", "mysql", "nginx", "apache",
        "docker", "jenkins", "git", "deploy", "backup", "monitor",
        "guest", "info", "support", "service", "sysadmin", "webmaster",
    }

    def __init__(self, config: Config):
        """
        Initialize classifier with configuration.

        Args:
            config: Application configuration containing severity settings.
        """
        self.config = config
        self.severity_config = config.severity
        self.detection_config = config.detection
        self.patterns_config = config.patterns

    def classify(self, ip_attempts: IPAttempts) -> SeverityLevel:
        """
        Classify severity for an IP's attempts.

        Args:
            ip_attempts: Aggregated attempts for a single IP.

        Returns:
            SeverityLevel classification.
        """
        breakdown = self.get_score_breakdown(ip_attempts)
        return breakdown["severity"]

    def get_score_breakdown(self, ip_attempts: IPAttempts) -> dict[str, float | SeverityLevel]:
        """
        Get detailed score breakdown for an IP's attempts.

        Args:
            ip_attempts: Aggregated attempts for a single IP.

        Returns:
            Dictionary with individual scores and final severity.
        """
        # Calculate individual factor scores (0.0 to 1.0)
        attempt_count_score = self._score_attempt_count(ip_attempts.attempt_count)
        unique_users_score = self._score_unique_users(ip_attempts.unique_users)
        velocity_score = self._score_velocity(ip_attempts.average_velocity)
        odd_hours_score = self._score_odd_hours(ip_attempts.timestamps)
        pattern_score = self._score_patterns(ip_attempts.unique_users)

        # Weighted total score
        total_score = (
            attempt_count_score * self.severity_config.attempt_count_weight
            + unique_users_score * self.severity_config.unique_users_weight
            + velocity_score * self.severity_config.velocity_weight
            + odd_hours_score * self.severity_config.odd_hours_weight
            + pattern_score * self.severity_config.pattern_weight
        )

        # Determine severity from total score
        if total_score <= self.severity_config.low_max_score:
            severity = SeverityLevel.LOW
        elif total_score <= self.severity_config.medium_max_score:
            severity = SeverityLevel.MEDIUM
        elif total_score <= self.severity_config.high_max_score:
            severity = SeverityLevel.HIGH
        else:
            severity = SeverityLevel.CRITICAL

        return {
            "total_score": round(total_score, 3),
            "attempt_count_score": round(attempt_count_score, 3),
            "unique_users_score": round(unique_users_score, 3),
            "velocity_score": round(velocity_score, 3),
            "odd_hours_score": round(odd_hours_score, 3),
            "pattern_score": round(pattern_score, 3),
            "severity": severity,
        }

    def _score_attempt_count(self, count: int) -> float:
        """Score based on number of attempts (0.0 to 1.0)."""
        # Linear scale with thresholds:
        # 1 = 0.0, 3 = 0.15, 5 = 0.3, 10 = 0.5, 20 = 0.7, 50 = 0.85, 100 = 1.0
        if count <= 1:
            return 0.0
        elif count <= 3:
            return 0.15
        elif count <= 5:
            return 0.35
        elif count <= 10:
            return 0.55
        elif count <= 20:
            return 0.7
        elif count <= 50:
            return 0.85
        else:
            return 1.0

    def _score_unique_users(self, users: set[str]) -> float:
        """Score based on number of unique users (0.0 to 1.0)."""
        count = len(users)
        if count <= 1:
            return 0.0
        # More aggressive: 2 = 0.3, 3 = 0.5, 5 = 0.8, 10+ = 1.0
        if count == 2:
            return 0.3
        elif count == 3:
            return 0.5
        elif count <= 5:
            return 0.8
        else:
            return 1.0

    def _score_velocity(self, attempts_per_minute: float) -> float:
        """Score based on attempt velocity (0.0 to 1.0)."""
        if attempts_per_minute <= 1:
            return 0.0
        # 1/min = 0.0, 2/min = 0.3, 5/min = 0.5, 10/min = 0.7, 20/min = 0.85, 50+/min = 1.0
        if attempts_per_minute <= 2:
            return 0.3
        elif attempts_per_minute <= 5:
            return 0.5
        elif attempts_per_minute <= 10:
            return 0.7
        elif attempts_per_minute <= 20:
            return 0.85
        else:
            return 1.0

    def _score_odd_hours(self, timestamps: list[datetime]) -> float:
        """Score based on attempts during odd hours (0.0 to 1.0)."""
        if not timestamps:
            return 0.0

        odd_start = self.detection_config.odd_hours_start
        odd_end = self.detection_config.odd_hours_end

        odd_count = 0
        for ts in timestamps:
            hour = ts.hour
            if odd_start < odd_end:
                # Normal range (e.g., 0-6)
                if odd_start <= hour < odd_end:
                    odd_count += 1
            else:
                # Wrapped range (e.g., 22-6)
                if hour >= odd_start or hour < odd_end:
                    odd_count += 1

        ratio = odd_count / len(timestamps)
        return ratio

    def _score_patterns(self, users: set[str]) -> float:
        """Score based on suspicious username patterns (0.0 to 1.0)."""
        if not users:
            return 0.0

        # Count common usernames
        common_count = sum(1 for u in users if u.lower() in self.COMMON_USERNAMES)
        common_ratio = common_count / len(users)

        # Also check patterns config
        config_common = {u.lower() for u in self.patterns_config.common_usernames}
        config_common_count = sum(1 for u in users if u.lower() in config_common)
        config_common_ratio = config_common_count / len(users)

        # Use the higher ratio, but scale it up
        base_score = max(common_ratio, config_common_ratio)
        # Scale: 0.5 ratio = 0.7 score, 1.0 ratio = 1.0 score
        return min(base_score * 1.5, 1.0)

    def _create_alert(self, ip_attempts: IPAttempts, severity: SeverityLevel) -> Alert:
        """Create an Alert from IPAttempts and severity."""

        # Determine pattern type
        if ip_attempts.attempt_count >= 50:
            pattern = "massive_brute_force"
        elif ip_attempts.unique_user_count >= 5:
            pattern = "credential_stuffing"
        elif ip_attempts.average_velocity > 10:
            pattern = "rapid_brute_force"
        else:
            pattern = "brute_force"

        # Calculate velocity
        velocity = ip_attempts.average_velocity

        return Alert(
            ip=ip_attempts.ip,
            severity=severity,
            pattern=pattern,
            attempt_count=ip_attempts.attempt_count,
            unique_users=ip_attempts.unique_user_count,
            time_window_start=ip_attempts.first_attempt,
            time_window_end=ip_attempts.last_attempt,
            details={
                "velocity": round(velocity, 2),
                "odd_hours": any(
                    self.detection_config.odd_hours_start <= ts.hour
                    < self.detection_config.odd_hours_end
                    for ts in ip_attempts.timestamps
                ),
                "time_window_seconds": ip_attempts.time_window.total_seconds(),
            },
        )


def classify_severity(ip_attempts: IPAttempts, config: Config) -> SeverityLevel:
    """
    Convenience function to classify severity.

    Args:
        ip_attempts: Aggregated attempts for a single IP.
        config: Application configuration.

    Returns:
        Seveation.
    """
    classifier = SeverityClassifier(config)
    return classifier.classify(ip_attempts)
