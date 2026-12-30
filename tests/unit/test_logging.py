import json
import logging

import pytest

from blackspyre.platform.logging import REDACTED, JsonRedactingFormatter


@pytest.mark.unit
def test_json_formatter_redacts_sensitive_fields_and_bearer_tokens() -> None:
    formatter = JsonRedactingFormatter(process_role="core", component="test")
    record = logging.LogRecord(
        name="blackspyre.core.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Header Authorization: Bearer abc.def.ghi",
        args=(),
        exc_info=None,
    )
    record.grpc_token = "super-sensitive"
    record.nested = {"api_key": "k-123", "safe_field": "visible", "password": "pw"}

    rendered = json.loads(formatter.format(record))
    assert "abc.def.ghi" not in rendered["event"]
    assert REDACTED in rendered["event"]
    assert rendered["fields"]["grpc_token"] == REDACTED
    assert rendered["fields"]["nested"]["api_key"] == REDACTED
    assert rendered["fields"]["nested"]["password"] == REDACTED
    assert rendered["fields"]["nested"]["safe_field"] == "visible"
    assert rendered["process_role"] == "core"
