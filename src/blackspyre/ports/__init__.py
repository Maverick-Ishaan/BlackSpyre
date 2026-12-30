"""Abstract boundary ports for BlackSpyre (no concrete I/O implementations)."""

from blackspyre.ports.clock import Clock
from blackspyre.ports.integrity import Hasher, ManifestSigner
from blackspyre.ports.repositories import (
    AuditRepository,
    CorrelationRepository,
    CursorStreamRepository,
    DeceptionRepository,
    DetectionRepository,
    EventRepository,
    GraphRepository,
    IncidentRepository,
    ResponseRepository,
    RiskLedgerRepository,
    SensorCheckpointRepository,
)
from blackspyre.ports.secrets import SecretStore
from blackspyre.ports.sensors import TelemetryAdapter

__all__ = [
    "AuditRepository",
    "Clock",
    "CorrelationRepository",
    "CursorStreamRepository",
    "DeceptionRepository",
    "DetectionRepository",
    "EventRepository",
    "GraphRepository",
    "Hasher",
    "IncidentRepository",
    "ManifestSigner",
    "ResponseRepository",
    "RiskLedgerRepository",
    "SecretStore",
    "SensorCheckpointRepository",
    "TelemetryAdapter",
]
