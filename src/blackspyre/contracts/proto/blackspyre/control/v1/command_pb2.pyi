from google.protobuf.internal import containers as _containers
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class CommandType(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    COMMAND_TYPE_UNSPECIFIED: _ClassVar[CommandType]
    COMMAND_TYPE_PING: _ClassVar[CommandType]
    COMMAND_TYPE_REQUEST_HEARTBEAT: _ClassVar[CommandType]
    COMMAND_TYPE_RELOAD_SENSOR_CONFIG: _ClassVar[CommandType]

class CommandStatus(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    COMMAND_STATUS_UNSPECIFIED: _ClassVar[CommandStatus]
    COMMAND_STATUS_ACCEPTED: _ClassVar[CommandStatus]
    COMMAND_STATUS_COMPLETED: _ClassVar[CommandStatus]
    COMMAND_STATUS_REJECTED: _ClassVar[CommandStatus]
    COMMAND_STATUS_EXPIRED: _ClassVar[CommandStatus]
    COMMAND_STATUS_REPLAY_DETECTED: _ClassVar[CommandStatus]
    COMMAND_STATUS_UNAUTHORIZED: _ClassVar[CommandStatus]
COMMAND_TYPE_UNSPECIFIED: CommandType
COMMAND_TYPE_PING: CommandType
COMMAND_TYPE_REQUEST_HEARTBEAT: CommandType
COMMAND_TYPE_RELOAD_SENSOR_CONFIG: CommandType
COMMAND_STATUS_UNSPECIFIED: CommandStatus
COMMAND_STATUS_ACCEPTED: CommandStatus
COMMAND_STATUS_COMPLETED: CommandStatus
COMMAND_STATUS_REJECTED: CommandStatus
COMMAND_STATUS_EXPIRED: CommandStatus
COMMAND_STATUS_REPLAY_DETECTED: CommandStatus
COMMAND_STATUS_UNAUTHORIZED: CommandStatus

class CommandEnvelope(_message.Message):
    __slots__ = ("command_id", "schema_version", "command_type", "target_endpoint_id", "target_sensor_id", "issued_at_utc", "expires_at_utc", "nonce", "issuer_id", "authorization_ref", "parameters_sha256", "safe_parameters")
    class SafeParametersEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    COMMAND_ID_FIELD_NUMBER: _ClassVar[int]
    SCHEMA_VERSION_FIELD_NUMBER: _ClassVar[int]
    COMMAND_TYPE_FIELD_NUMBER: _ClassVar[int]
    TARGET_ENDPOINT_ID_FIELD_NUMBER: _ClassVar[int]
    TARGET_SENSOR_ID_FIELD_NUMBER: _ClassVar[int]
    ISSUED_AT_UTC_FIELD_NUMBER: _ClassVar[int]
    EXPIRES_AT_UTC_FIELD_NUMBER: _ClassVar[int]
    NONCE_FIELD_NUMBER: _ClassVar[int]
    ISSUER_ID_FIELD_NUMBER: _ClassVar[int]
    AUTHORIZATION_REF_FIELD_NUMBER: _ClassVar[int]
    PARAMETERS_SHA256_FIELD_NUMBER: _ClassVar[int]
    SAFE_PARAMETERS_FIELD_NUMBER: _ClassVar[int]
    command_id: str
    schema_version: str
    command_type: CommandType
    target_endpoint_id: str
    target_sensor_id: str
    issued_at_utc: str
    expires_at_utc: str
    nonce: str
    issuer_id: str
    authorization_ref: str
    parameters_sha256: str
    safe_parameters: _containers.ScalarMap[str, str]
    def __init__(self, command_id: _Optional[str] = ..., schema_version: _Optional[str] = ..., command_type: _Optional[_Union[CommandType, str]] = ..., target_endpoint_id: _Optional[str] = ..., target_sensor_id: _Optional[str] = ..., issued_at_utc: _Optional[str] = ..., expires_at_utc: _Optional[str] = ..., nonce: _Optional[str] = ..., issuer_id: _Optional[str] = ..., authorization_ref: _Optional[str] = ..., parameters_sha256: _Optional[str] = ..., safe_parameters: _Optional[_Mapping[str, str]] = ...) -> None: ...

class CommandResult(_message.Message):
    __slots__ = ("command_id", "schema_version", "status", "executed_at_utc", "endpoint_id", "sensor_id", "reason", "audit_ref")
    COMMAND_ID_FIELD_NUMBER: _ClassVar[int]
    SCHEMA_VERSION_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    EXECUTED_AT_UTC_FIELD_NUMBER: _ClassVar[int]
    ENDPOINT_ID_FIELD_NUMBER: _ClassVar[int]
    SENSOR_ID_FIELD_NUMBER: _ClassVar[int]
    REASON_FIELD_NUMBER: _ClassVar[int]
    AUDIT_REF_FIELD_NUMBER: _ClassVar[int]
    command_id: str
    schema_version: str
    status: CommandStatus
    executed_at_utc: str
    endpoint_id: str
    sensor_id: str
    reason: str
    audit_ref: str
    def __init__(self, command_id: _Optional[str] = ..., schema_version: _Optional[str] = ..., status: _Optional[_Union[CommandStatus, str]] = ..., executed_at_utc: _Optional[str] = ..., endpoint_id: _Optional[str] = ..., sensor_id: _Optional[str] = ..., reason: _Optional[str] = ..., audit_ref: _Optional[str] = ...) -> None: ...
