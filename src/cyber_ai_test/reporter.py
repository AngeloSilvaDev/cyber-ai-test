"""JSON report generator for cyber-ai-test."""

import json
from datetime import datetime
from pathlib import Path
from typing import Any, TextIO

from cyber_ai_test.models import Report, SeverityLevel


class JSONReporter:
    """Generates JSON reports from analysis results."""

    def generate(
        self,
        report: Report,
        pretty: bool = False,
        output: str | Path | TextIO | None = None,
        min_severity: SeverityLevel | None = None,
        top_n: int | None = None,
    ) -> str:
        """
        Generate JSON report.

        Args:
            report: The Report object to serialize.
            pretty: If True, pretty-print JSON with indentation.
            output: Optional output destination (file path, Path, or file-like object).
                    If None, returns JSON string.
            min_severity: Minimum severity level to include in alerts.
            top_n: Maximum number of top offenders to include.

        Returns:
            JSON string. If output is provided, also writes to output.
        """
        # Prepare data dict
        data = self._prepare_data(report, min_severity, top_n)

        # Serialize
        if pretty:
            json_str = json.dumps(data, indent=2, ensure_ascii=False, default=str)
        else:
            json_str = json.dumps(data, separators=(",", ":"), ensure_ascii=False, default=str)

        # Write to output if provided
        if output is not None:
            self._write_output(json_str, output)

        return json_str

    def _prepare_data(
        self,
        report: Report,
        min_severity: SeverityLevel | None = None,
        top_n: int | None = None,
    ) -> dict[str, Any]:
        """Prepare report data with optional filtering."""
        # Convert to dict
        data = report.model_dump()

        # Add computed time_window field to alerts and remove datetime fields
        for alert in data["alerts"]:
            if "time_window_start" in alert and "time_window_end" in alert:
                # Convert to ISO format if not already
                start = alert["time_window_start"]
                end = alert["time_window_end"]
                if isinstance(start, datetime):
                    start = start.isoformat()
                if isinstance(end, datetime):
                    end = end.isoformat()
                alert["time_window"] = f"{start}/{end}"
                # Remove original datetime fields to avoid serialization issues
                del alert["time_window_start"]
                del alert["time_window_end"]

        # Filter alerts by severity
        if min_severity is not None:
            severity_order = [
                SeverityLevel.LOW,
                SeverityLevel.MEDIUM,
                SeverityLevel.HIGH,
                SeverityLevel.CRITICAL,
            ]
            min_index = severity_order.index(min_severity)
            allowed = set(severity_order[min_index:])

            data["alerts"] = [
                alert for alert in data["alerts"]
                if alert["severity"] in allowed
            ]

            # Recalculate summary counts for filtered alerts
            severity_counts = {"low": 0, "medium": 0, "high": 0, "critical": 0}
            for alert in data["alerts"]:
                severity_counts[alert["severity"]] += 1
            data["summary"]["alerts_by_severity"] = severity_counts

        # Sort top offenders by attempt count descending
        if data.get("top_offenders"):
            data["top_offenders"] = sorted(
                data["top_offenders"],
                key=lambda x: x.get("attempts", 0),
                reverse=True,
            )

        # Limit top offenders
        if top_n is not None and top_n > 0:
            data["top_offenders"] = data["top_offenders"][:top_n]

        return data

    def _write_output(self, json_str: str, output: str | Path | TextIO) -> None:
        """Write JSON string to output destination."""
        if isinstance(output, (str, Path)):
            with open(output, "w", encoding="utf-8") as f:
                f.write(json_str)
        else:
            # Assume it's a file-like object
            output.write(json_str)


def generate_report(
    report: Report,
    pretty: bool = False,
    output: str | Path | TextIO | None = None,
    min_severity: SeverityLevel | None = None,
    top_n: int | None = None,
) -> str:
    """
    Convenience function to generate JSON report.

    Args:
        report: The Report object to serialize.
        pretty: If True, pretty-print JSON with indentation.
        output: Optional output destination.
        min_severity: Minimum severity level to include.
        top_n: Maximum number of top offenders.

    Returns:
        JSON string if output is None.
    """
    reporter = JSONReporter()
    return reporter.generate(report, pretty, output, min_severity, top_n)
