"""CLI interface for cyber-ai-test."""

import sys
from pathlib import Path

import click

from cyber_ai_test.main import analyze_log
from cyber_ai_test.models import Config, SeverityLevel
from cyber_ai_test.reporter import generate_report


@click.command()
@click.argument("log_file", type=click.Path(exists=True, path_type=Path))
@click.option(
    "--config", "-c",
    type=click.Path(exists=True, path_type=Path),
    default=None,
    help="Configuration file path (default: config.yaml in current dir)",
)
@click.option(
    "--output", "-o",
    type=click.Path(path_type=Path),
    default=None,
    help="Output JSON file path (default: stdout)",
)
@click.option(
    "--format", "-f",
    type=click.Choice(["json", "json-pretty"]),
    default="json",
    help="Output format (default: json)",
)
@click.option(
    "--severity", "-s",
    type=click.Choice(["low", "medium", "high", "critical"], case_sensitive=False),
    default=None,
    help="Minimum severity to report (default: all)",
)
@click.option(
    "--top", "-t",
    type=int,
    default=None,
    help="Number of top offenders to include (default: all)",
)
@click.option(
    "--verbose", "-v",
    is_flag=True,
    help="Enable verbose logging",
)
@click.version_option(version="0.1.0", prog_name="cyber-ai-test")
def main(
    log_file: Path,
    config: Path | None,
    output: Path | None,
    format: str,
    severity: str | None,
    top: int | None,
    verbose: bool,
) -> None:
    """
    Cyber-AI-Test: Lightweight SSH brute-force log analyzer.

    Analyzes SSH authentication logs to detect brute-force attacks,
    identify suspicious IPs, and generate JSON reports.

    LOG_FILE: Path to auth.log file (supports .gz compressed files)
    """
    # Load configuration
    if config is None:
        # Try default config.yaml in current directory
        default_config = Path("config.yaml")
        cfg = Config.from_yaml(default_config) if default_config.exists() else Config()
    else:
        cfg = Config.from_yaml(config)

    # Parse severity filter
    min_severity = None
    if severity:
        min_severity = SeverityLevel(severity.lower())

    # Analyze log
    try:
        report = analyze_log(
            log_path=log_file,
            config=cfg,
            min_severity=min_severity,
            top_n=top,
        )
    except Exception as e:
        click.echo(f"Error analyzing log: {e}", err=True)
        sys.exit(1)

    # Generate and output report
    pretty = format == "json-pretty"
    try:
        if output:
            generate_report(
                report,
                pretty=pretty,
                output=output,
                min_severity=min_severity,
                top_n=top,
            )
        else:
            json_output = generate_report(
                report,
                pretty=pretty,
                min_severity=min_severity,
                top_n=top,
            )
            click.echo(json_output)
    except Exception as e:
        click.echo(f"Error generating report: {e}", err=True)
        sys.exit(1)


if __name__ == "__main__":
    main()
