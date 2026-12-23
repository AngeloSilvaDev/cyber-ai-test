"""Main entry point and orchestration for cyber-ai-test."""

import json
import time
from pathlib import Path

from cyber_ai_test.detector import BruteForceDetector
from cyber_ai_test.models import Config, Report, SeverityLevel
from cyber_ai_test.parsers import parse_log_file
from cyber_ai_test.reporter import JSONReporter
from cyber_ai_test.severity import SeverityClassifier

# Severity order for filtering and sorting
SEVERITY_ORDER = [
    SeverityLevel.LOW,
    SeverityLevel.MEDIUM,
    SeverityLevel.HIGH,
    SeverityLevel.CRITICAL,
]
SEVERITY_RANK = {level: i for i, level in enumerate(SEVERITY_ORDER)}

FAILED_EVENT_TYPES = ("failed_password", "invalid_user")


def analyze_log(
    log_path: Path,
    config: Config,
    min_severity: SeverityLevel | None = None,
    top_n: int | None = None,
) -> Report:
    """
    Analyze a log file and generate a report.

    Args:
        log_path: Path to log file.
        config: Configuration.
        min_severity: Minimum severity to include in alerts.
        top_n: Maximum number of top offenders.

    Returns:
        Report object.
    """
    start_time = time.perf_counter()

    # Parse log file
    entries = list(parse_log_file(log_path, skip_malformed=config.processing.skip_malformed_lines))

    # Detect brute force
    ip_attempts, total_failed = BruteForceDetector(config).analyze(entries)

    # Classify severity
    classifier = SeverityClassifier(config)
    alerts = []
    for ip_attempt in ip_attempts:
        severity = classifier.classify(ip_attempt)
        # Filter by minimum severity
        if min_severity is not None and SEVERITY_RANK[severity] < SEVERITY_RANK[min_severity]:
            continue

        alert = classifier._create_alert(ip_attempt, severity)
        alerts.append(alert)

    # Sort alerts by severity (highest first) then by attempt count
    alerts.sort(key=lambda a: (SEVERITY_RANK.get(a.severity, 0), a.attempt_count), reverse=True)

    # Prepare top offenders
    top_offenders = [
        {"ip": a.ip, "attempts": a.attempt_count, "severity": a.severity.value}
        for a in alerts
    ]
    if top_n is not None:
        top_offenders = top_offenders[:top_n]

    # Calculate summary
    unique_ips = {e.ip for e in entries if e.event_type.value in FAILED_EVENT_TYPES}

    severity_counts = {"low": 0, "medium": 0, "high": 0, "critical": 0}
    for alert in alerts:
        severity_counts[alert.severity.value] += 1

    processing_time_ms = int((time.perf_counter() - start_time) * 1000)

    report = Report(
        metadata={
            "generated_at": time.time(),
            "log_file": str(log_path),
            "config_used": {
                "failed_attempt_threshold": config.detection.failed_attempt_threshold,
                "time_window_minutes": config.detection.time_window_minutes,
            },
            "processing_time_ms": processing_time_ms,
        },
        summary={
            "total_lines_processed": len(entries),
            "total_failed_attempts": total_failed,
            "unique_ips": len(unique_ips),
            "alerts_by_severity": severity_counts,
        },
        alerts=alerts,
        top_offenders=top_offenders,
    )

    return report


def analyze_log_file(
    log_path: Path,
    config: Config | None = None,
    min_severity: SeverityLevel | None = None,
    top_n: int | None = None,
) -> dict:
    """
    Analyze a log file and return a report dictionary.

    Args:
        log_path: Path to log file (supports .gz).
        config: Optional configuration (uses default if not provided).
        min_severity: Minimum severity level to include in alerts.
        top_n: Maximum number of top offenders to include.

    Returns:
        Report as dictionary.
    """
    report = analyze_log(log_path, config or Config(), min_severity, top_n)

    # Convert to dict using reporter
    reporter = JSONReporter()
    return reporter._prepare_data(report, min_severity, top_n)


def run_analysis(
    log_path: Path,
    config_path: Path | None = None,
    output_path: Path | None = None,
    format: str = "json",
    min_severity: str | None = None,
    top_n: int | None = None,
) -> None:
    """
    Run full analysis and output report.

    Args:
        log_path: Path to log file.
        config_path: Optional path to config file.
        output_path: Optional path to output file.
        format: Output format (json or json-pretty).
        min_severity: Minimum severity filter.
        top_n: Maximum top offenders.
    """
    # Load config
    config = Config.from_yaml(config_path) if config_path else Config()

    # Parse severity
    severity = None
    if min_severity:
        severity = SeverityLevel(min_severity.lower())

    # Analyze
    report_dict = analyze_log_file(
        log_path=log_path,
        config=config,
        min_severity=severity,
        top_n=top_n,
    )

    # Output
    pretty = format == "json-pretty"
    json_str = json.dumps(
        report_dict,
        indent=2 if pretty else None,
        separators=(",", ":") if not pretty else None,
        default=str,
    )

    if output_path:
        output_path.write_text(json_str)
    else:
        print(json_str)


if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("Usage: python -m cyber_ai_test.main <log_file>")
        sys.exit(1)

    log_path = Path(sys.argv[1])
    report_dict = analyze_log_file(log_path)
    print(json.dumps(report_dict, indent=2, default=str))
