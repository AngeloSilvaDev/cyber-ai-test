#!/usr/bin/env python3
"""
Synthetic SSH auth.log generator for testing cyber-ai-test.

Generates realistic auth.log entries with configurable attack scenarios.
"""

import argparse
import gzip
import random
import sys
from datetime import datetime, timedelta
from pathlib import Path
from typing import TextIO


# Common usernames for attacks
COMMON_USERNAMES = [
    "root", "admin", "administrator", "user", "test", "ubuntu",
    "pi", "oracle", "postgres", "mysql", "nginx", "apache",
    "docker", "jenkins", "git", "deploy", "backup", "monitor",
    "guest", "info", "support", "service", "sysadmin", "webmaster"
]

# Regular usernames (non-root)
REGULAR_USERNAMES = [
    "alice", "bob", "charlie", "david", "eve", "frank",
    "grace", "henry", "iris", "jack", "kate", "leo",
    "mia", "nathan", "olivia", "paul", "quinn", "rachel",
    "sam", "tina", "umar", "victor", "wendy", "xavier",
    "yara", "zoe"
]

# Private IP ranges
PRIVATE_IP_RANGES = [
    ("10.0.0.0", "10.255.255.255"),
    ("172.16.0.0", "172.31.255.255"),
    ("192.168.0.0", "192.168.255.255"),
]

# Public IP ranges (sample)
PUBLIC_IP_RANGES = [
    ("1.0.0.0", "1.255.255.255"),
    ("8.0.0.0", "8.255.255.255"),
    ("45.0.0.0", "45.255.255.255"),
    ("103.0.0.0", "103.255.255.255"),
    ("185.0.0.0", "185.255.255.255"),
]


def ip_to_int(ip: str) -> int:
    """Convert IP address to integer."""
    parts = ip.split(".")
    return (int(parts[0]) << 24) + (int(parts[1]) << 16) + (int(parts[2]) << 8) + int(parts[3])


def int_to_ip(num: int) -> str:
    """Convert integer to IP address."""
    return f"{(num >> 24) & 255}.{(num >> 16) & 255}.{(num >> 8) & 255}.{num & 255}"


def random_ip(private: bool = True) -> str:
    """Generate a random IP address."""
    if private:
        range_start, range_end = random.choice(PRIVATE_IP_RANGES)
    else:
        range_start, range_end = random.choice(PUBLIC_IP_RANGES)
    start = ip_to_int(range_start)
    end = ip_to_int(range_end)
    return int_to_ip(random.randint(start, end))


def random_timestamp(base: datetime, max_offset_hours: int) -> datetime:
    """Generate a random timestamp within max_offset_hours from base."""
    offset = timedelta(seconds=random.randint(0, max_offset_hours * 3600))
    return base + offset


def format_syslog_timestamp(dt: datetime) -> str:
    """Format datetime as syslog timestamp (e.g., 'Jan 15 10:23:45')."""
    return dt.strftime("%b %d %H:%M:%S")


def generate_failed_password(hostname: str, ip: str, username: str, pid: int) -> str:
    """Generate a 'Failed password' log entry."""
    return (
        f"Failed password for {username} from {ip} port {random.randint(1024, 65535)} ssh2"
    )


def generate_invalid_user(hostname: str, ip: str, username: str, pid: int) -> str:
    """Generate an 'Invalid user' log entry."""
    return f"Invalid user {username} from {ip} port {random.randint(1024, 65535)}"


def generate_accepted_password(hostname: str, ip: str, username: str, pid: int) -> str:
    """Generate an 'Accepted password' log entry."""
    return (
        f"Accepted password for {username} from {ip} port {random.randint(1024, 65535)} ssh2"
    )


def generate_connection_closed(hostname: str, ip: str, pid: int) -> str:
    """Generate a 'Connection closed' log entry."""
    return f"Connection closed by {ip} port {random.randint(1024, 65535)}"


def generate_disconnected(hostname: str, ip: str, pid: int) -> str:
    """Generate a 'Disconnected' log entry."""
    return f"Disconnected from {ip} port {random.randint(1024, 65535)}"


class LogGenerator:
    """Generates synthetic auth.log entries."""

    def __init__(
        self,
        lines: int,
        attack_scenario: str = "mixed_normal",
        time_range_hours: int = 24,
        hostname: str = "server01",
        seed: int | None = None,
    ):
        self.lines = lines
        self.attack_scenario = attack_scenario
        self.time_range_hours = time_range_hours
        self.hostname = hostname
        if seed is not None:
            random.seed(seed)

        self.base_time = datetime.now() - timedelta(hours=time_range_hours)
        self.pid_counter = 1000

    def _next_pid(self) -> int:
        self.pid_counter += 1
        return self.pid_counter

    def _write_line(self, f: TextIO, dt: datetime, message: str) -> None:
        """Write a single log line."""
        timestamp = format_syslog_timestamp(dt)
        pid = self._next_pid()
        f.write(f"{timestamp} {self.hostname} sshd[{pid}]: {message}\n")

    def generate_brute_force_single_ip(self, f: TextIO, num_attempts: int) -> None:
        """Generate brute force from single IP."""
        ip = random_ip(private=False)
        username = random.choice(COMMON_USERNAMES)

        for i in range(num_attempts):
            dt = random_timestamp(self.base_time, self.time_range_hours)
            self._write_line(f, dt, generate_failed_password(self.hostname, ip, username, self._next_pid()))

    def generate_credential_stuffing(self, f: TextIO, num_attempts: int) -> None:
        """Generate credential stuffing: one IP, many usernames."""
        ip = random_ip(private=False)
        usernames = random.sample(COMMON_USERNAMES, min(num_attempts, len(COMMON_USERNAMES)))

        for i in range(num_attempts):
            dt = random_timestamp(self.base_time, self.time_range_hours)
            username = usernames[i % len(usernames)]
            self._write_line(f, dt, generate_failed_password(self.hostname, ip, username, self._next_pid()))

    def generate_distributed_attack(self, f: TextIO, num_ips: int, attempts_per_ip: int) -> None:
        """Generate distributed attack: many IPs, few attempts each."""
        for _ in range(num_ips):
            ip = random_ip(private=False)
            username = random.choice(COMMON_USERNAMES)
            for _ in range(attempts_per_ip):
                dt = random_timestamp(self.base_time, self.time_range_hours)
                self._write_line(f, dt, generate_failed_password(self.hostname, ip, username, self._next_pid()))

    def generate_slow_brute_force(self, f: TextIO, num_attempts: int, hours_spread: int) -> None:
        """Generate slow brute force: low rate over long period."""
        ip = random_ip(private=False)
        username = random.choice(COMMON_USERNAMES)

        for i in range(num_attempts):
            dt = self.base_time + timedelta(hours=i * (hours_spread / num_attempts))
            self._write_line(f, dt, generate_failed_password(self.hostname, ip, username, self._next_pid()))

    def generate_normal_traffic(self, f: TextIO, num_lines: int) -> None:
        """Generate normal SSH traffic (mix of success/fail)."""
        for _ in range(num_lines):
            dt = random_timestamp(self.base_time, self.time_range_hours)
            ip = random_ip(private=True)
            event_type = random.choices(
                ["failed", "success", "invalid", "closed", "disconnected"],
                weights=[0.1, 0.6, 0.05, 0.15, 0.1],
                k=1
            )[0]

            if event_type == "failed":
                username = random.choice(REGULAR_USERNAMES)
                self._write_line(f, dt, generate_failed_password(self.hostname, ip, username, self._next_pid()))
            elif event_type == "success":
                username = random.choice(REGULAR_USERNAMES)
                self._write_line(f, dt, generate_accepted_password(self.hostname, ip, username, self._next_pid()))
            elif event_type == "invalid":
                username = random.choice(COMMON_USERNAMES)
                self._write_line(f, dt, generate_invalid_user(self.hostname, ip, username, self._next_pid()))
            elif event_type == "closed":
                self._write_line(f, dt, generate_connection_closed(self.hostname, ip, self._next_pid()))
            else:
                self._write_line(f, dt, generate_disconnected(self.hostname, ip, self._next_pid()))

    def generate(self, output: TextIO) -> None:
        """Generate logs based on attack scenario."""
        if self.attack_scenario == "brute_force_single_ip":
            # 80% attack, 20% normal
            attack_lines = int(self.lines * 0.8)
            normal_lines = self.lines - attack_lines
            self.generate_brute_force_single_ip(output, attack_lines)
            self.generate_normal_traffic(output, normal_lines)

        elif self.attack_scenario == "credential_stuffing":
            attack_lines = int(self.lines * 0.7)
            normal_lines = self.lines - attack_lines
            self.generate_credential_stuffing(output, attack_lines)
            self.generate_normal_traffic(output, normal_lines)

        elif self.attack_scenario == "distributed_attack":
            num_ips = 20
            attempts_per_ip = max(1, self.lines // num_ips)
            self.generate_distributed_attack(output, num_ips, attempts_per_ip)
            normal_lines = self.lines - (num_ips * attempts_per_ip)
            if normal_lines > 0:
                self.generate_normal_traffic(output, normal_lines)

        elif self.attack_scenario == "slow_brute_force":
            attack_lines = int(self.lines * 0.5)
            normal_lines = self.lines - attack_lines
            self.generate_slow_brute_force(output, attack_lines, self.time_range_hours)
            self.generate_normal_traffic(output, normal_lines)

        elif self.attack_scenario == "mixed_normal":
            # Mix of different attack types + normal
            remaining = self.lines
            # Add a brute force
            bf_lines = min(50, remaining // 4)
            self.generate_brute_force_single_ip(output, bf_lines)
            remaining -= bf_lines
            # Add credential stuffing
            cs_lines = min(30, remaining // 4)
            self.generate_credential_stuffing(output, cs_lines)
            remaining -= cs_lines
            # Add distributed
            dist_lines = min(40, remaining // 4)
            self.generate_distributed_attack(output, 10, dist_lines // 10)
            remaining -= dist_lines
            # Rest normal
            if remaining > 0:
                self.generate_normal_traffic(output, remaining)

        else:
            # Default: all normal
            self.generate_normal_traffic(output, self.lines)


def main():
    parser = argparse.ArgumentParser(
        description="Generate synthetic SSH auth.log entries for testing"
    )
    parser.add_argument(
        "--lines", "-n", type=int, default=1000,
        help="Number of log lines to generate (default: 1000)"
    )
    parser.add_argument(
        "--scenario", "-s", choices=[
            "brute_force_single_ip", "credential_stuffing",
            "distributed_attack", "slow_brute_force", "mixed_normal", "normal"
        ], default="mixed_normal",
        help="Attack scenario to simulate (default: mixed_normal)"
    )
    parser.add_argument(
        "--hours", type=int, default=24,
        help="Time range in hours (default: 24)"
    )
    parser.add_argument(
        "--hostname", default="server01",
        help="Hostname in log entries (default: server01)"
    )
    parser.add_argument(
        "--output", "-o", type=Path,
        help="Output file path (default: stdout)"
    )
    parser.add_argument(
        "--gzip", "-z", action="store_true",
        help="Compress output with gzip"
    )
    parser.add_argument(
        "--seed", type=int,
        help="Random seed for reproducible output"
    )

    args = parser.parse_args()

    # Open output
    if args.output:
        if args.gzip or args.output.suffix == ".gz":
            f: TextIO = gzip.open(args.output, "wt", encoding="utf-8")
        else:
            f = open(args.output, "w", encoding="utf-8")
    else:
        f = sys.stdout

    try:
        generator = LogGenerator(
            lines=args.lines,
            attack_scenario=args.scenario,
            time_range_hours=args.hours,
            hostname=args.hostname,
            seed=args.seed,
        )
        generator.generate(f)
    finally:
        if f is not sys.stdout:
            f.close()


if __name__ == "__main__":
    main()