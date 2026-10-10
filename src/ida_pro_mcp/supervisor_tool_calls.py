"""Route tool calls and enforce out-of-process evaluation deadlines."""

import copy
import logging
import socket

from .call_deadlines import eval_call_timeout

logger = logging.getLogger(__name__)


def handle_tools_call(owner, request_obj: dict) -> dict | None:
    sup = owner._require_supervisor()
    params = request_obj.get("params") or {}
    tool_name = params.get("name", "")
    request_id = request_obj.get("id")

    if tool_name in owner.IDB_MANAGEMENT_TOOLS:
        return owner._original_dispatch(request_obj)

    def error_result(error: dict) -> dict:
        return owner._jsonrpc_result(request_id, owner._call_tool_result(error, is_error=True))

    arguments = copy.deepcopy(params.get("arguments") or {})
    database = arguments.pop(owner._DATABASE_ARG, None)
    if not isinstance(database, str) or not database:
        return error_result({"error": owner._DATABASE_REQUIRED_ERROR})
    try:
        session = sup.resolve_session(database)
    except Exception as error:
        return error_result({"error": str(error)})

    forwarded = copy.deepcopy(request_obj)
    forwarded.setdefault("params", {})["arguments"] = arguments
    hard_timeout = eval_call_timeout(forwarded)
    # Do not charge queue time against another call's execution deadline.
    if not session.call_lock.acquire(blocking=False):
        return error_result({"error": f"Session '{database}' already has a running tool call", "busy": True})
    try:
        return sup._worker_rpc(
            session, forwarded,
            timeout=hard_timeout if hard_timeout is not None else owner.WORKER_CALL_TIMEOUT_SEC or None,
        )
    except socket.timeout:
        if hard_timeout is not None:
            terminated = False
            with sup._lock:
                if (sup.sessions.get(database) is session and session.backend == "worker"
                        and session.owned and session.process is not None):
                    # SIGTERM is handled by Python and cannot run while Hex-Rays
                    # holds the GIL. Kill this owned worker, never an adopted one.
                    session.process.kill()
                    session.process.wait(timeout=5)
                    sup._cleanup_partial_database(session.input_path, preserve=session.preexisting_parts)
                    sup._unregister_session_locked(database)
                    terminated = True
            logger.error(
                "eval_hard_timeout session=%s pid=%s timeout_sec=%s terminated=%s",
                database, session.pid, hard_timeout, terminated, exc_info=True,
            )
            recovery = (
                "The worker was terminated; unsaved database changes were lost. "
                "Reopen the binary before making further analysis calls."
                if terminated else
                "The instance is not owned by this supervisor and was not terminated. "
                "Stop the unresponsive instance and reopen the binary headlessly."
            )
            return error_result({
                "error": f"Python evaluation exceeded its {hard_timeout:g}s response deadline. {recovery}",
                "terminated": terminated,
            })
        return error_result({
            "error": (
                f"Worker for session '{database}' did not respond within "
                f"{owner.WORKER_CALL_TIMEOUT_SEC:.0f}s; it is still busy with an "
                "earlier call. The session is kept open — retry later or "
                "raise IDA_MCP_WORKER_CALL_TIMEOUT."
            ),
            "busy": True,
        })
    except Exception as error:
        logger.exception("worker_call_failed session=%s tool=%s", database, tool_name)
        return error_result({"error": str(error)})
    finally:
        session.call_lock.release()
