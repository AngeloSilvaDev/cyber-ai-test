"""Data models for cyber-ai-test security log analyzer."""

from datetime import datetime, timedelta
from enum import StrEnum
from ipaddress import AddressValueError, IPv4Address, IPv6Address
from typing import Any

from pydantic import BaseModel, Field, field_validator, model_validator
from pydantic.config import ConfigDict


class EventType(StrEnum):
    """Types of SSH log events."""

    FAILED_PASSWORD = "failed_password"
    INVALID_USER = "invalid_user"
    ACCEPTED_PASSWORD = "accepted_password"
    CONNECTION_CLOSED = "connection_closed"
    DISCONNECTED = "disconnected"
    OTHER = "other"


class SeverityLevel(StrEnum):
    """Alert severity levels."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


    def __lt__(self, other: "SeverityLevel") -> bool:
        return _severity_rank(self) < _severity_rank(other)

    def __le__(self, other: "SeverityLevel") -> bool:
        return self == other or self < other

    def __gt__(self, other: "SeverityLevel") -> bool:
        return not (self <= other)

    def __ge__(self, other: "SeverityLevel") -> bool:
        return not (self < other)


def _severity_rank(severity: SeverityLevel) -> int:
    return list(SeverityLevel).index(severity)


class LogEntry(BaseModel):
    """Parsed SSH log entry."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    timestamp: datetime
    ip: str
    username: str
    event_type: EventType
    raw_message: str
    origin: str | None = None
    source_port: int | None = Field(default=None, ge=1, le=65535)

    @field_validator("ip")
    @classmethod
    def validate_ip(cls, v: str) -> str:
        """Validate IP address (IPv4 or IPv6)."""
        try:
            IPv4Address(v)
            return v
        except AddressValueError:
            pass
        try:
            IPv6Address(v)
            return v
        except AddressValueError as e:
            raise ValueError(f"Invalid IP address: {v}") from e

    @field_validator("username")
    @classmethod
    def validate_username(cls, v: str) -> str:
        """Validate username is not empty."""
        if not v or not v.strip():
            raise ValueError("Username cannot be empty")
        return v.strip()

    @field_validator("raw_message")
    @classmethod
    def validate_raw_message(cls, v: str) -> str:
        """Validate raw message is not empty."""
        if not v or not v.strip():
            raise ValueError("Raw message cannot be empty")
        return v.strip()


class IPAttempts(BaseModel):
    """Aggregated attempts per IP address."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    ip: str
    attempt_count: int = Field(ge=0)
    first_attempt: datetime
    last_attempt: datetime
    unique_users: set[str] = Field(default_factory=set)
    timestamps: list[datetime] = Field(default_factory=list)

    @field_validator("ip")
    @classmethod
    def validate_ip(cls, v: str) -> str:
        """Validate IP address."""
        try:
            IPv4Address(v)
            return v
        except AddressValueError:
            pass
        try:
            IPv6Address(v)
            return v
        except AddressValueError as e:
            raise ValueError(f"Invalid IP address: {v}") from e

    @property
    def time_window(self) -> timedelta:
        """Calculate the time window duration."""
        if not self.timestamps:
            return timedelta(0)
        return self.last_attempt - self.first_attempt

    @property
    def unique_user_count(self) -> int:
        """Get count of unique users."""
        return len(self.unique_users)

    @property
    def average_velocity(self) -> float:
        """Calculate average attempts per minute."""
        window_minutes = self.time_window.total_seconds() / 60
        if window_minutes <= 0:
            return float(self.attempt_count)
        return self.attempt_count / window_minutes


class Alert(BaseModel):
    """Detection alert."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    ip: str
    severity: SeverityLevel
    pattern: str
    attempt_count: int = Field(ge=1)
    unique_users: int = Field(ge=1)
    time_window_start: datetime
    time_window_end: datetime
    details: dict[str, Any] = Field(default_factory=dict)

    @field_validator("ip")
    @classmethod
    def validate_ip(cls, v: str) -> str:
        """Validate IP address."""
        try:
            IPv4Address(v)
            return v
        except AddressValueError:
            pass
        try:
            IPv6Address(v)
            return v
        except AddressValueError as e:
            raise ValueError(f"Invalid IP address: {v}") from e


class DetectionConfig(BaseModel):
    """Detection configuration."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    failed_attempt_threshold: int = Field(default=5, ge=1)
    time_window_minutes: int = Field(default=5, ge=1)
    min_unique_users_for_suspicious: int = Field(default=2, ge=1)
    odd_hours_start: int = Field(default=0, ge=0, le=23)
    odd_hours_end: int = Field(default=6, ge=0, le=23)

    @model_validator(mode="after")
    def validate_odd_hours(self) -> "DetectionConfig":
        """Validate odd hours range."""
        if self.odd_hours_start == self.odd_hours_end:
            raise ValueError("odd_hours_start and odd_hours_end cannot be equal")
        return self


class SeverityConfig(BaseModel):
    """Severity scoring configuration."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    attempt_count_weight: float = Field(default=0.5, ge=0.0, le=1.0)
    unique_users_weight: float = Field(default=0.2, ge=0.0, le=1.0)
    velocity_weight: float = Field(default=0.15, ge=0.0, le=1.0)
    odd_hours_weight: float = Field(default=0.1, ge=0.0, le=1.0)
    pattern_weight: float = Field(default=0.05, ge=0.0, le=1.0)

    low_max_score: float = Field(default=0.25, ge=0.0, le=1.0)
    medium_max_score: float = Field(default=0.45, ge=0.0, le=1.0)
    high_max_score: float = Field(default=0.7, ge=0.0, le=1.0)

    @model_validator(mode="after")
    def validate_weights_sum(self) -> "SeverityConfig":
        """Validate weights sum to 1.0."""
        total = (
            self.attempt_count_weight
            + self.unique_users_weight
            + self.velocity_weight
            + self.odd_hours_weight
            + self.pattern_weight
        )
        if abs(total - 1.0) > 0.001:
            raise ValueError(f"Severity weights must sum to 1.0, got {total}")
        return self

    @model_validator(mode="after")
    def validate_thresholds_order(self) -> "SeverityConfig":
        """Validate threshold ordering."""
        if not (self.low_max_score < self.medium_max_score < self.high_max_score):
            raise ValueError("Severity thresholds must be ordered: low < medium < high")
        return self


class PatternsConfig(BaseModel):
    """Patterns configuration."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    common_usernames: list[str] = Field(default_factory=list)
    credential_stuffing_indicators: list[str] = Field(default_factory=list)


class OutputConfig(BaseModel):
    """Output configuration."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    default_format: str = Field(default="json", pattern="^(json|json-pretty)$")
    default_top_offenders: int = Field(default=10, ge=1)
    include_raw_details: bool = Field(default=False)


class ProcessingConfig(BaseModel):
    """Processing configuration."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    max_memory_mb: int = Field(default=500, ge=100)
    chunk_size: int = Field(default=10000, ge=100)
    skip_malformed_lines: bool = Field(default=True)
    log_malformed_lines: bool = Field(default=False)


class Config(BaseModel):
    """Main configuration model."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    detection: DetectionConfig = Field(default_factory=DetectionConfig)
    severity: SeverityConfig = Field(default_factory=SeverityConfig)
    patterns: PatternsConfig = Field(default_factory=PatternsConfig)
    output: OutputConfig = Field(default_factory=OutputConfig)
    processing: ProcessingConfig = Field(default_factory=ProcessingConfig)

    @classmethod
    def from_yaml(cls, path: str) -> "Config":
        """Load configuration from YAML file."""
        import yaml

        with open(path) as f:
            data = yaml.safe_load(f)
        return cls(**data)


class Report(BaseModel):
    """Final JSON report."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    metadata: dict[str, Any]
    summary: dict[str, Any]
    alerts: list[Alert]
    top_offenders: list[dict[str, Any]]
