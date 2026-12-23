"""Offline scenario-level evaluation of the SSH detector using synthetic logs."""
import json
from datetime import datetime, timedelta
from statistics import median
from time import perf_counter

from cyber_ai_test.detector import BruteForceDetector
from cyber_ai_test.models import Config
from cyber_ai_test.parsers import SSHLogParser


def records(kinds, gap=1, process="sshd", ip="192.0.2.10"):
    messages = {"F": "Failed password for guest", "S": "Accepted password for guest",
                "I": "Invalid user guest", "P": "Failed password for invalid user guest"}
    for i, kind in enumerate(kinds):
        event_time = datetime(2026, 1, 1) + timedelta(seconds=i * gap)
        yield (f"{event_time:%b %d %H:%M:%S} lab {process}[100]: {messages[kind]} "
               f"from {ip} port 3022 ssh2")


def run():
    # Labels encode the scenario author's intent, including ambiguous cases.
    cases = [
        ("repeated failure burst", True, records("F" * 12)),
        ("mixed account failures", True, records("IFIFI")),
        ("legitimate mistypes", False, records("FFS")),
        ("two separate user retries", False, records("FFFSFFF")),
        ("benign misconfigured client", False, records("F" * 7)),
        ("low frequency abuse", True, records("F" * 7, gap=120)),
        ("three failed invalid account attempts", False, records("IPIPIP")),
        ("quoted log in unrelated program", False, records("F" * 8, process="monitor")),
        ("successful access after burst", True, records("FFFFFS")),
        ("reordered records", True, reversed(list(records("FFFFF")))),
        ("single log replayed", False, list(records("F")) * 7),
        ("IPv6 repeated failure", True, records("FFFFF", ip="2001:db8::a")),
    ]
    detector = BruteForceDetector(Config())
    parser = SSHLogParser(year=2026)
    outcomes = {}
    for label, expected, lines in cases:
        prediction = bool(detector.detect(parser.parse_lines(lines)))
        outcomes[label] = ("T" if prediction == expected else "F") + ("P" if prediction else "N")
    counts = {key: list(outcomes.values()).count(key) for key in ("TP", "TN", "FP", "FN")}
    tp, fp, fn = counts["TP"], counts["FP"], counts["FN"]
    metrics = dict(precision=tp / (tp + fp), recall=tp / (tp + fn), f1=2 * tp / (2 * tp + fp + fn))
    # Each event has its own source port. Parsing is excluded from the timings.
    burst = list(parser.parse_lines(
        line.replace("port 3022", f"port {i + 1024}")
        for i, line in enumerate(records("F" * 4000, gap=0))
    ))
    elapsed = []
    for _ in range(3):
        start = perf_counter()
        assert detector.detect(burst)[0].attempt_count == len(burst)
        elapsed.append(perf_counter() - start)
    print(json.dumps(dict(outcomes=outcomes, counts=counts, metrics=metrics,
                          median_seconds=median(elapsed)), indent=2))


if __name__ == "__main__":
    run()
