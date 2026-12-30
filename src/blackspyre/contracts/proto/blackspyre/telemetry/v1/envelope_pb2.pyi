from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class OriginMode(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    ORIGIN_MODE_UNSPECIFIED: _ClassVar[OriginMode]
    ORIGIN_MODE_LIVE: _ClassVar[OriginMode]
    ORIGIN_MODE_SIMULATION: _ClassVar[OriginMode]
    ORIGIN_MODE_LAB_REPLAY: _ClassVar[OriginMode]

class Priority(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    PRIORITY_UNSPECIFIED: _ClassVar[Priority]
    PRIORITY_LOW: _ClassVar[Priority]
    PRIORITY_NORMAL: _ClassVar[Priority]
    PRIORITY_HIGH: _ClassVar[Priority]
    PRIORITY_CRITICAL: _ClassVar[Priority]

class AckStatus(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    ACK_STATUS_UNSPECIFIED: _ClassVar[AckStatus]
    ACK_STATUS_ACCEPTED: _ClassVar[AckStatus]
    ACK_STATUS_DUPLICATE: _ClassVar[AckStatus]
    ACK_STATUS_REJECTED: _ClassVar[AckStatus]
    ACK_STATUS_BACKPRESSURE: _ClassVar[AckStatus]
ORIGIN_MODE_UNSPECIFIED: OriginMode
ORIGIN_MODE_LIVE: OriginMode
ORIGIN_MODE_SIMULATION: OriginMode
ORIGIN_MODE_LAB_REPLAY: OriginMode
PRIORITY_UNSPECIFIED: Priority
PRIORITY_LOW: Priority
PRIORITY_NORMAL: Priority
PRIORITY_HIGH: Priority
PRIORITY_CRITICAL: Priority
ACK_STATUS_UNSPECIFIED: AckStatus
ACK_STATUS_ACCEPTED: AckStatus
ACK_STATUS_DUPLICATE: AckStatus
ACK_STATUS_REJECTED: AckStatus
ACK_STATUS_BACKPRESSURE: AckStatus

class SourceMetadata(_message.Message):
    __slots__ = ("collector_type", "channel", "provider", "source_record_id", "schema_version")
    COLLECTOR_TYPE_FIELD_NUMBER: _ClassVar[int]
    CHANNEL_FIELD_NUMBER: _ClassVar[int]
    PROVIDER_FIELD_NUMBER: _ClassVar[int]
    SOURCE_RECORD_ID_FIELD_NUMBER: _ClassVar[int]
    SCHEMA_VERSION_FIELD_NUMBER: _ClassVar[int]
    collector_type: str
    channel: str
    provider: str
    source_record_id: str
    schema_version: str
    def __init__(self, collector_type: _Optional[str] = ..., channel: _Optional[str] = ..., provider: _Optional[str] = ..., source_record_id: _Optional[str] = ..., schema_version: _Optional[str] = ...) -> None: ...

class RawPayload(_message.Message):
    __slots__ = ("content_type", "payload", "payload_sha256")
    CONTENT_TYPE_FIELD_NUMBER: _ClassVar[int]
    PAYLOAD_FIELD_NUMBER: _ClassVar[int]
    PAYLOAD_SHA256_FIELD_NUMBER: _ClassVar[int]
    content_type: str
    payload: bytes
    payload_sha256: str
    def __init__(self, content_type: _Optional[str] = ..., payload: _Optional[bytes] = ..., payload_sha256: _Optional[str] = ...) -> None: ...

class TelemetryEnvelope(_message.Message):
    __slots__ = ("event_id", "sequence_number", "sensor_timestamp_utc", "ingest_timestamp_utc", "endpoint_id", "sensor_id", "sensor_version", "session_id", "origin_mode", "priority", "schema_version", "source", "raw")
    EVENT_ID_FIELD_NUMBER: _ClassVar[int]
    SEQUENCE_NUMBER_FIELD_NUMBER: _ClassVar[int]
    SENSOR_TIMESTAMP_UTC_FIELD_NUMBER: _ClassVar[int]
    INGEST_TIMESTAMP_UTC_FIELD_NUMBER: _ClassVar[int]
    ENDPOINT_ID_FIELD_NUMBER: _ClassVar[int]
    SENSOR_ID_FIELD_NUMBER: _ClassVar[int]
    SENSOR_VERSION_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    ORIGIN_MODE_FIELD_NUMBER: _ClassVar[int]
    PRIORITY_FIELD_NUMBER: _ClassVar[int]
    SCHEMA_VERSION_FIELD_NUMBER: _ClassVar[int]
    SOURCE_FIELD_NUMBER: _ClassVar[int]
    RAW_FIELD_NUMBER: _ClassVar[int]
    event_id: str
    sequence_number: int
    sensor_timestamp_utc: str
    ingest_timestamp_utc: str
    endpoint_id: str
    sensor_id: str
    sensor_version: str
    session_id: str
    origin_mode: OriginMode
    priority: Priority
    schema_version: str
    source: SourceMetadata
    raw: RawPayload
    def __init__(self, event_id: _Optional[str] = ..., sequence_number: _Optional[int] = ..., sensor_timestamp_utc: _Optional[str] = ..., ingest_timestamp_utc: _Optional[str] = ..., endpoint_id: _Optional[str] = ..., sensor_id: _Optional[str] = ..., sensor_version: _Optional[str] = ..., session_id: _Optional[str] = ..., origin_mode: _Optional[_Union[OriginMode, str]] = ..., priority: _Optional[_Union[Priority, str]] = ..., schema_version: _Optional[str] = ..., source: _Optional[_Union[SourceMetadata, _Mapping]] = ..., raw: _Optional[_Union[RawPayload, _Mapping]] = ...) -> None: ...

class TelemetryAck(_message.Message):
    __slots__ = ("event_id", "sequence_number", "status", "ingest_timestamp_utc", "reason", "delete_from_spool")
    EVENT_ID_FIELD_NUMBER: _ClassVar[int]
    SEQUENCE_NUMBER_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    INGEST_TIMESTAMP_UTC_FIELD_NUMBER: _ClassVar[int]
    REASON_FIELD_NUMBER: _ClassVar[int]
    DELETE_FROM_SPOOL_FIELD_NUMBER: _ClassVar[int]
    event_id: str
    sequence_number: int
    status: AckStatus
    ingest_timestamp_utc: str
    reason: str
    delete_from_spool: bool
    def __init__(self, event_id: _Optional[str] = ..., sequence_number: _Optional[int] = ..., status: _Optional[_Union[AckStatus, str]] = ..., ingest_timestamp_utc: _Optional[str] = ..., reason: _Optional[str] = ..., delete_from_spool: _Optional[bool] = ...) -> None: ...
