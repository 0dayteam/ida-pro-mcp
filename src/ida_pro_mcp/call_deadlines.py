"""Transport budgets for Python evaluation, independent of the worker GIL."""

import math

# sync.py gives native cancellation five seconds to return a partial result.
# Leave one additional second for the worker to serialize its response.
EVAL_RESPONSE_GRACE_SEC = 6.0
PROXY_RESPONSE_GRACE_SEC = 2.0


def eval_call_timeout(request: dict) -> float | None:
    if request.get("method") != "tools/call":
        return None
    params = request.get("params") or {}
    if params.get("name") != "py_eval":
        return None
    value = (params.get("arguments") or {}).get("timeout_sec", 10.0)
    if isinstance(value, bool):
        return None
    try:
        seconds = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(seconds) or not 0 < seconds <= 120:
        return None
    return seconds + EVAL_RESPONSE_GRACE_SEC
