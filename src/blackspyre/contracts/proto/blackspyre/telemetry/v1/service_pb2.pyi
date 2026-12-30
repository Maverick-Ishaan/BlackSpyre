from blackspyre.contracts.proto.blackspyre.telemetry.v1 import envelope_pb2 as _envelope_pb2
from blackspyre.contracts.proto.blackspyre.telemetry.v1 import events_pb2 as _events_pb2
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class SensorFrame(_message.Message):
    __slots__ = ("schema_version", "event", "heartbeat", "batch_meta")
    SCHEMA_VERSION_FIELD_NUMBER: _ClassVar[int]
    EVENT_FIELD_NUMBER: _ClassVar[int]
    HEARTBEAT_FIELD_NUMBER: _ClassVar[int]
    BATCH_META_FIELD_NUMBER: _ClassVar[int]
    schema_version: str
    event: _envelope_pb2.TelemetryEnvelope
    heartbeat: _events_pb2.SensorHeartbeat
    batch_meta: _events_pb2.TelemetryBatch
    def __init__(self, schema_version: _Optional[str] = ..., event: _Optional[_Union[_envelope_pb2.TelemetryEnvelope, _Mapping]] = ..., heartbeat: _Optional[_Union[_events_pb2.SensorHeartbeat, _Mapping]] = ..., batch_meta: _Optional[_Union[_events_pb2.TelemetryBatch, _Mapping]] = ...) -> None: ...

class CoreFrame(_message.Message):
    __slots__ = ("schema_version", "ack", "backpressure")
    SCHEMA_VERSION_FIELD_NUMBER: _ClassVar[int]
    ACK_FIELD_NUMBER: _ClassVar[int]
    BACKPRESSURE_FIELD_NUMBER: _ClassVar[int]
    schema_version: str
    ack: _envelope_pb2.TelemetryAck
    backpressure: BackpressureSignal
    def __init__(self, schema_version: _Optional[str] = ..., ack: _Optional[_Union[_envelope_pb2.TelemetryAck, _Mapping]] = ..., backpressure: _Optional[_Union[BackpressureSignal, _Mapping]] = ...) -> None: ...

class BackpressureSignal(_message.Message):
    __slots__ = ("pause_non_critical", "suggested_backoff_ms", "reason")
    PAUSE_NON_CRITICAL_FIELD_NUMBER: _ClassVar[int]
    SUGGESTED_BACKOFF_MS_FIELD_NUMBER: _ClassVar[int]
    REASON_FIELD_NUMBER: _ClassVar[int]
    pause_non_critical: bool
    suggested_backoff_ms: int
    reason: str
    def __init__(self, pause_non_critical: _Optional[bool] = ..., suggested_backoff_ms: _Optional[int] = ..., reason: _Optional[str] = ...) -> None: ...
