from google.protobuf.internal import containers as _containers
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class AdapterState(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    ADAPTER_STATE_UNSPECIFIED: _ClassVar[AdapterState]
    ADAPTER_STATE_HEALTHY: _ClassVar[AdapterState]
    ADAPTER_STATE_DEGRADED: _ClassVar[AdapterState]
    ADAPTER_STATE_FAILED: _ClassVar[AdapterState]
    ADAPTER_STATE_STOPPED: _ClassVar[AdapterState]

class OverflowPolicy(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    OVERFLOW_POLICY_UNSPECIFIED: _ClassVar[OverflowPolicy]
    OVERFLOW_POLICY_DROP_OLDEST_LOW_PRIORITY: _ClassVar[OverflowPolicy]
    OVERFLOW_POLICY_DROP_NEWEST_LOW_PRIORITY: _ClassVar[OverflowPolicy]
ADAPTER_STATE_UNSPECIFIED: AdapterState
ADAPTER_STATE_HEALTHY: AdapterState
ADAPTER_STATE_DEGRADED: AdapterState
ADAPTER_STATE_FAILED: AdapterState
ADAPTER_STATE_STOPPED: AdapterState
OVERFLOW_POLICY_UNSPECIFIED: OverflowPolicy
OVERFLOW_POLICY_DROP_OLDEST_LOW_PRIORITY: OverflowPolicy
OVERFLOW_POLICY_DROP_NEWEST_LOW_PRIORITY: OverflowPolicy

class AdapterHealth(_message.Message):
    __slots__ = ("adapter_name", "state", "last_error", "events_collected", "events_dropped")
    ADAPTER_NAME_FIELD_NUMBER: _ClassVar[int]
    STATE_FIELD_NUMBER: _ClassVar[int]
    LAST_ERROR_FIELD_NUMBER: _ClassVar[int]
    EVENTS_COLLECTED_FIELD_NUMBER: _ClassVar[int]
    EVENTS_DROPPED_FIELD_NUMBER: _ClassVar[int]
    adapter_name: str
    state: AdapterState
    last_error: str
    events_collected: int
    events_dropped: int
    def __init__(self, adapter_name: _Optional[str] = ..., state: _Optional[_Union[AdapterState, str]] = ..., last_error: _Optional[str] = ..., events_collected: _Optional[int] = ..., events_dropped: _Optional[int] = ...) -> None: ...

class SensorHeartbeat(_message.Message):
    __slots__ = ("endpoint_id", "sensor_id", "sensor_version", "session_id", "timestamp_utc", "sequence_number", "queue_depth", "spool_bytes_used", "spool_bytes_limit", "dropped_event_count", "replayed_event_count", "lag_milliseconds", "adapters")
    ENDPOINT_ID_FIELD_NUMBER: _ClassVar[int]
    SENSOR_ID_FIELD_NUMBER: _ClassVar[int]
    SENSOR_VERSION_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    TIMESTAMP_UTC_FIELD_NUMBER: _ClassVar[int]
    SEQUENCE_NUMBER_FIELD_NUMBER: _ClassVar[int]
    QUEUE_DEPTH_FIELD_NUMBER: _ClassVar[int]
    SPOOL_BYTES_USED_FIELD_NUMBER: _ClassVar[int]
    SPOOL_BYTES_LIMIT_FIELD_NUMBER: _ClassVar[int]
    DROPPED_EVENT_COUNT_FIELD_NUMBER: _ClassVar[int]
    REPLAYED_EVENT_COUNT_FIELD_NUMBER: _ClassVar[int]
    LAG_MILLISECONDS_FIELD_NUMBER: _ClassVar[int]
    ADAPTERS_FIELD_NUMBER: _ClassVar[int]
    endpoint_id: str
    sensor_id: str
    sensor_version: str
    session_id: str
    timestamp_utc: str
    sequence_number: int
    queue_depth: int
    spool_bytes_used: int
    spool_bytes_limit: int
    dropped_event_count: int
    replayed_event_count: int
    lag_milliseconds: int
    adapters: _containers.RepeatedCompositeFieldContainer[AdapterHealth]
    def __init__(self, endpoint_id: _Optional[str] = ..., sensor_id: _Optional[str] = ..., sensor_version: _Optional[str] = ..., session_id: _Optional[str] = ..., timestamp_utc: _Optional[str] = ..., sequence_number: _Optional[int] = ..., queue_depth: _Optional[int] = ..., spool_bytes_used: _Optional[int] = ..., spool_bytes_limit: _Optional[int] = ..., dropped_event_count: _Optional[int] = ..., replayed_event_count: _Optional[int] = ..., lag_milliseconds: _Optional[int] = ..., adapters: _Optional[_Iterable[_Union[AdapterHealth, _Mapping]]] = ...) -> None: ...

class TelemetryBatch(_message.Message):
    __slots__ = ("batch_id", "sensor_id", "session_id", "first_sequence_number", "last_sequence_number", "is_replay", "dropped_since_last_batch", "overflow_policy")
    BATCH_ID_FIELD_NUMBER: _ClassVar[int]
    SENSOR_ID_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    FIRST_SEQUENCE_NUMBER_FIELD_NUMBER: _ClassVar[int]
    LAST_SEQUENCE_NUMBER_FIELD_NUMBER: _ClassVar[int]
    IS_REPLAY_FIELD_NUMBER: _ClassVar[int]
    DROPPED_SINCE_LAST_BATCH_FIELD_NUMBER: _ClassVar[int]
    OVERFLOW_POLICY_FIELD_NUMBER: _ClassVar[int]
    batch_id: str
    sensor_id: str
    session_id: str
    first_sequence_number: int
    last_sequence_number: int
    is_replay: bool
    dropped_since_last_batch: int
    overflow_policy: OverflowPolicy
    def __init__(self, batch_id: _Optional[str] = ..., sensor_id: _Optional[str] = ..., session_id: _Optional[str] = ..., first_sequence_number: _Optional[int] = ..., last_sequence_number: _Optional[int] = ..., is_replay: _Optional[bool] = ..., dropped_since_last_batch: _Optional[int] = ..., overflow_policy: _Optional[_Union[OverflowPolicy, str]] = ...) -> None: ...
