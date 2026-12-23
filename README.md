# Cyber AI Test

[![Tests](https://github.com/PROLX368/cyber-ai-test/actions/workflows/tests.yml/badge.svg)](https://github.com/PROLX368/cyber-ai-test/actions/workflows/tests.yml)

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)

An offline SSH authentication log analyzer for Python 3.11+. It parses supported log entries, groups failed attempts by source, applies configured thresholds and emits a JSON report with alert severity and top offenders.

## Install

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install '.[dev]'
```

## Analyze a synthetic fixture

```sh
cyber-ai-test data/synthetic_logs/brute_force.log --config config.yaml --format json-pretty
python -m pytest --cov=cyber_ai_test
```

Use --output to write a report, --severity to filter alerts and --help for the full CLI reference. Treat original authentication logs and generated reports as sensitive.

## Architecture

SSH text → parser → validated Pydantic entries → threshold detector → severity classifier → JSON report. The analyzer runs locally. A flagged address is an investigative lead. Confirm the event against host context and authentication records before taking action.

## Event policy

The parser recognizes sshd and sshd-session syslog records with a host and process prefix.
IPv6 spellings are canonicalized. Malformed addresses and source ports follow the configured
skip policy. For each source IP, an accepted password starts a new failure window. A previous
peak still appears in the report. The interval includes events exactly at the time limit.
An invalid-user record followed within five seconds by an explicit failed password for that
invalid account counts once when host, process, username, address and source port agree.
The timestamp of the first record anchors this pair. Repeated identical lines remain separate
observations because legacy syslog provides no reliable unique event ID. A shared source IP,
a replayed file or an accepted password on another host can distort the result.
Use a separate input per host and calendar year. Syslog dates use the parser's configured year.

## Reproducible benchmark

Run `PYTHONPATH=src python scripts/benchmark_detection.py` from the repository root.
Twelve labeled synthetic scenarios evaluate the presence of an alert. The benchmark also
times the detector on 4,000 simultaneous failures over three runs. Parsing is excluded
from the timed section. Results describe this corpus only. Review false positives from
misconfigured legitimate clients and duplicated feeds before using alerts operationally.

## Testing and scope

GitHub Actions tests the installed CLI on Python 3.12. The analyzer uses Pydantic records and YAML configuration and runs on existing logs. Keep original inputs and derived JSON reports in a private directory. This CLI has no web interface.


## Version

0.1.0

## Local verification

133 tests passed with 94.04% branch-inclusive coverage. Results were recorded on Python 3.14 with disposable data and network isolation.

## Author

Angelo Lucas · [PROLX368](https://github.com/PROLX368)
