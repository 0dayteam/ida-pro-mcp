"""Integration regressions for GIL-independent evaluation deadline routing."""

import json
from unittest.mock import Mock

import pytest

from ida_pro_mcp import idalib_supervisor as owner, server


@pytest.mark.parametrize("owned", [True, False])
def test_eval_timeout_reaps_only_owned_worker(monkeypatch, tmp_path, owned):
    binary = tmp_path / "sample.elf"
    binary.write_bytes(b"fixture")
    preserved = binary.with_name(binary.name + ".id0")
    preserved.write_bytes(b"preexisting")
    created = binary.with_name(binary.name + ".id1")
    created.write_bytes(b"new working data")
    process = Mock()
    session = owner.WorkerSession(
        session_id="test", input_path=str(binary), filename=binary.name,
        owned=owned, process=process, preexisting_parts={preserved},
    )
    sup = owner.IdalibSupervisor(owner.mcp)
    with sup._lock:
        sup._register_session_locked(session, str(binary))
    monkeypatch.setattr(owner, "supervisor", sup)
    monkeypatch.setattr(sup, "resolve_session", lambda _: session)
    rpc = Mock(side_effect=TimeoutError("native SDK stalled"))
    monkeypatch.setattr(sup, "_worker_rpc", rpc)
    result = owner._handle_tools_call({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "py_eval", "arguments": {"database": "test", "code": "native()", "timeout_sec": 0.1}},
    })
    error = json.loads(result["result"]["content"][0]["text"])
    assert error["terminated"] is owned
    assert result["result"]["isError"] is True
    assert rpc.call_args.kwargs["timeout"] == 6.1
    assert ("test" in sup.sessions) is not owned
    assert preserved.read_bytes() == b"preexisting"
    assert created.exists() is not owned
    assert session.call_lock.acquire(blocking=False)
    session.call_lock.release()
    if owned:
        process.kill.assert_called_once_with()
        process.wait.assert_called_once_with(timeout=5)
    else:
        process.kill.assert_not_called()


def test_proxy_allows_eval_timeout_longer_than_thirty_seconds(monkeypatch):
    connection = Mock()
    connection.getresponse.return_value.status = 200
    connection.getresponse.return_value.read.return_value = b'{"jsonrpc":"2.0","id":1,"result":{}}'
    factory = Mock(return_value=connection)
    monkeypatch.setattr(server.http.client, "HTTPConnection", factory)
    server._proxy_to_ida({"method": "tools/call", "params": {"name": "py_eval", "arguments": {"timeout_sec": 60}}})
    assert factory.call_args.kwargs["timeout"] == 68
    connection.close.assert_called_once_with()
