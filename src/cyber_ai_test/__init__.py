"""cyber-ai-test: Lightweight Python security log analyzer for SSH brute-force detection."""

__version__ = "0.1.0"
__author__ = "Security Team"
__email__ = "security@example.com"

from cyber_ai_test.models import (
    Alert,
    Config,
    DetectionConfig,
    EventType,
    IPAttempts,
    LogEntry,
    OutputConfig,
    PatternsConfig,
    ProcessingConfig,
    Report,
    SeverityConfig,
    SeverityLevel,
)

__all__ = [
    "LogEntry",
    "IPAttempts",
    "Alert",
    "SeverityLevel",
    "Config",
    "Report",
    "EventType",
    "DetectionConfig",
    "SeverityConfig",
    "PatternsConfig",
    "OutputConfig",
    "ProcessingConfig",
    "__version__",
]
