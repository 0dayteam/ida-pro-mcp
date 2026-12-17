import argparse
import atexit
import http.client
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
import traceback
from typing import Any, BinaryIO, TYPE_CHECKING, TypedDict
from urllib.parse import parse_qs, urlparse

if TYPE_CHECKING:
    from ida_pro_mcp.ida_mcp.zeromcp import (
        EXTERNAL_BASE_HEADER,
        McpHttpRequestHandler,
        McpServer,
        get_current_request_external_base_url,
    )
    from ida_pro_mcp.ida_mcp.zeromcp.jsonrpc import JsonRpcRequest, JsonRpcResponse
else:
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "ida_mcp"))
    from zeromcp import (
        EXTERNAL_BASE_HEADER,
        McpHttpRequestHandler,
        McpServer,
        get_current_request_external_base_url,
    )
    from zeromcp.jsonrpc import JsonRpcRequest, JsonRpcResponse

    sys.path.pop(0)

try:
    from .idalib_supervisor import IdalibOpenResult
except ImportError:
    from idalib_supervisor import IdalibOpenResult

try:
    from .installer import (
        list_available_clients,
        print_mcp_config,
        run_install_command,
        set_ida_rpc,
    )
except ImportError:
    from installer import (
        list_available_clients,
        print_mcp_config,
        run_install_command,
        set_ida_rpc,
    )

try:
    from .ida_mcp.discovery import discover_instances, probe_instance
except ImportError:
    try:
        from ida_mcp.discovery import discover_instances, probe_instance
    except ImportError:
        sys.path.insert(0, os.path.join(os.path.dirname(__file__), "ida_mcp"))
        from discovery import discover_instances, probe_instance

        sys.path.pop(0)

from ida_pro_mcp import __version__
from ida_pro_mcp.call_deadlines import eval_call_timeout, PROXY_RESPONSE_GRACE_SEC


class ProxyToolInfo(TypedDict, total=False):
    name: str
    description: str
    inputSchema: dict[str, Any]
    outputSchema: dict[str, Any]


class ProxyToolsListResult(TypedDict):
    tools: list[ProxyToolInfo]
    total: int
    active_host: str
    active_port: int


DEFAULT_IDA_HOST = "127.0.0.1"
DEFAULT_IDA_PORT = 13337
IDA_HOST = DEFAULT_IDA_HOST
IDA_PORT = DEFAULT_IDA_PORT
_ida_rpc_selected = False
_headless_process: subprocess.Popen[bytes] | None = None
_headless_target: tuple[str, int] | None = None
_headless_lock = threading.Lock()

class ProxyMcpServer(McpServer):
    """Send catalog changes on the same serial stdio stream as responses."""

    _catalog_stdout: BinaryIO | None = None

    def stdio(self, stdin: BinaryIO | None = None, stdout: BinaryIO | None = None):
        self._catalog_stdout = stdout if stdout is not None else sys.stdout.buffer
        try:
            return super().stdio(stdin=stdin, stdout=self._catalog_stdout)
        finally:
            self._catalog_stdout = None

    def notify_tools_changed(self) -> None:
        if self._catalog_stdout is not None:
            self._catalog_stdout.write(
                b'{"jsonrpc":"2.0","method":"notifications/tools/list_changed","params":{}}\n'
            )
            self._catalog_stdout.flush()


mcp = ProxyMcpServer("ida-pro-mcp")
dispatch_original = mcp.registry.dispatch

_OUTPUT_PATH_RE = re.compile(r"^/output/([a-f0-9-]+)\.(\w+)$")


def _get_proxy_request_path() -> str:
    """Build the proxied MCP path, preserving enabled extensions."""
    enabled = sorted(getattr(mcp._enabled_extensions, "data", set()))
    if enabled:
        return f"/mcp?ext={','.join(enabled)}"
    return "/mcp"


def _get_proxy_request_headers() -> dict[str, str]:
    """Build proxy request headers, preserving HTTP MCP session identity."""
    headers = {"Content-Type": "application/json"}
    transport_session_id = mcp.get_current_transport_session_id()
    if transport_session_id and transport_session_id.startswith("http:"):
        session_id = transport_session_id.split(":", 1)[1]
        if session_id and session_id != "anonymous":
            headers["Mcp-Session-Id"] = session_id
    external_base_url = get_current_request_external_base_url()
    if external_base_url:
        headers[EXTERNAL_BASE_HEADER] = external_base_url
    return headers


def _proxy_to_ida(payload: bytes | str | dict) -> dict:
    """Send a JSON-RPC request to the configured IDA instance and return the response."""
    request = payload if isinstance(payload, dict) else json.loads(payload)
    eval_timeout = eval_call_timeout(request)
    if isinstance(payload, dict):
        payload = json.dumps(payload)
    if isinstance(payload, str):
        payload = payload.encode("utf-8")

    timeout = max(30, eval_timeout + PROXY_RESPONSE_GRACE_SEC) if eval_timeout is not None else 30
    conn = http.client.HTTPConnection(IDA_HOST, IDA_PORT, timeout=timeout)
    try:
        conn.request(
            "POST",
            _get_proxy_request_path(),
            payload,
            _get_proxy_request_headers(),
        )
        response = conn.getresponse()
        raw_data = response.read().decode()
        if response.status >= 400:
            raise RuntimeError(
                f"HTTP {response.status} {response.reason}: {raw_data}"
            )
        return json.loads(raw_data)
    finally:
        conn.close()


def _proxy_output_download(path: str) -> tuple[int, str, list[tuple[str, str]], bytes]:
    """Proxy a raw output download from the configured IDA instance."""
    conn = http.client.HTTPConnection(IDA_HOST, IDA_PORT, timeout=30)
    try:
        conn.request("GET", path)
        response = conn.getresponse()
        return response.status, response.reason, response.getheaders(), response.read()
    finally:
        conn.close()


def _stop_headless_process() -> None:
    global _headless_process, _headless_target
    with _headless_lock:
        process = _headless_process
        _headless_process = None
        _headless_target = None
    if process is not None and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def _start_headless_process() -> tuple[str, int]:
    global _headless_process, _headless_target
    with _headless_lock:
        if _headless_process is not None and _headless_process.poll() is None and _headless_target:
            return _headless_target
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = int(sock.getsockname()[1])
        process = subprocess.Popen(
            [sys.executable, "-m", "ida_pro_mcp.idalib_supervisor", "--host", "127.0.0.1", "--port", str(port)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=None,
        )
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise RuntimeError(f"Headless IDA exited with status {process.returncode}")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                    _headless_process = process
                    _headless_target = ("127.0.0.1", port)
                    return _headless_target
            except OSError:
                time.sleep(0.2)
        process.terminate()
        raise TimeoutError("Timed out waiting for headless IDA MCP server")


atexit.register(_stop_headless_process)


@mcp.tool
def open_binary(
    input_path: str,
    run_auto_analysis: bool = True,
    session_id: str | None = None,
) -> IdalibOpenResult:
    """Open a binary headlessly. Pass session.session_id as database to analysis tools."""
    global IDA_HOST, IDA_PORT
    try:
        IDA_HOST, IDA_PORT = _start_headless_process()
        result = _proxy_to_ida({
            "jsonrpc": "2.0", "id": int(time.time() * 1000), "method": "tools/call",
            "params": {"name": "idb_open", "arguments": {
                "input_path": input_path, "run_auto_analysis": run_auto_analysis,
                "preferred_session_id": session_id or "",
            }},
        })
        tool_result = result.get("result", result)
        if isinstance(tool_result, dict):
            structured = tool_result.get("structuredContent")
            if tool_result.get("isError"):
                content = tool_result.get("content", [])
                message = content[0].get("text", "Headless IDA tool failed") if content else "Headless IDA tool failed"
                return {"success": False, "error": message}
        if not isinstance(tool_result, dict) or not isinstance(structured, dict):
            return {"success": False, "error": f"Invalid response from headless IDA: {result}"}
    except Exception as e:
        traceback.print_exc(file=sys.stderr)
        return {"success": False, "error": str(e)}
    if structured.get("success") is True:
        mcp.notify_tools_changed()
    return structured


def _get_merged_tools_response(
    request: JsonRpcRequest | None = None,
) -> JsonRpcResponse | None:
    """Return the merged tools/list response for local and active IDA tools."""
    global IDA_HOST, IDA_PORT

    request_obj: JsonRpcRequest = request or {
        "jsonrpc": "2.0",
        "id": 0,
        "method": "tools/list",
        "params": {},
    }

    local_result = dispatch_original(request_obj)
    target = (IDA_HOST, IDA_PORT)
    try:
        if target == _headless_target or (
            not _ida_rpc_selected and target == (DEFAULT_IDA_HOST, DEFAULT_IDA_PORT)
        ):
            target = _start_headless_process()
            IDA_HOST, IDA_PORT = target
        ida_result = _proxy_to_ida(request_obj)
        if (
            local_result and "result" in local_result
            and ida_result and "result" in ida_result
        ):
            local_tools = local_result["result"].get("tools", [])
            local_tool_names = {tool["name"] for tool in local_tools}
            ida_tools = [
                tool for tool in ida_result["result"].get("tools", [])
                if tool.get("name") not in local_tool_names
            ]
            local_result["result"]["tools"] = ida_tools + local_tools
    except Exception:
        host, port = target
        print(f"[MCP] Backend tool catalog unavailable at {host}:{port}", file=sys.stderr)
        traceback.print_exc(file=sys.stderr)

    return local_result


@mcp.tool
def list_tools() -> ProxyToolsListResult:
    """List the same local and active IDA tools as the MCP tools/list endpoint."""
    response = _get_merged_tools_response()
    tools = []
    if response and "result" in response:
        tools = response["result"].get("tools", [])
    return {
        "tools": tools,
        "total": len(tools),
        "active_host": IDA_HOST,
        "active_port": IDA_PORT,
    }


def dispatch_proxy(request: dict | str | bytes | bytearray) -> JsonRpcResponse | None:
    """Dispatch local MCP methods and proxy the rest to IDA."""
    if not isinstance(request, dict):
        request_obj: JsonRpcRequest = json.loads(request)
    else:
        request_obj: JsonRpcRequest = request  # type: ignore

    if request_obj["method"] == "initialize":
        response = dispatch_original(request)
        if response and "result" in response:
            response["result"].setdefault("capabilities", {}).setdefault("tools", {})["listChanged"] = True
        return response
    if request_obj["method"].startswith("notifications/"):
        return dispatch_original(request)
    if request_obj["method"] == "tools/call":
        name = (request_obj.get("params") or {}).get("name")
        if name in ("open_binary", "list_tools"):
            return dispatch_original(request)
    if request_obj["method"] == "tools/list":
        return _get_merged_tools_response(request_obj)

    try:
        return _proxy_to_ida(request)
    except Exception as e:
        full_info = traceback.format_exc()
        request_id = request_obj.get("id")
        if request_id is None:
            return None  # Notification, no response needed

        shortcut = "Ctrl+Option+M" if sys.platform == "darwin" else "Ctrl+Alt+M"
        return JsonRpcResponse(
            {
                "jsonrpc": "2.0",
                "error": {
                    "code": -32000,
                    "message": (
                        "Failed to complete request to IDA Pro. "
                        f"Did you run Edit -> Plugins -> MCP ({shortcut}) to start the server?\n"
                        "The request was not retried automatically. "
                        "If this was a mutating operation, verify IDA state before retrying.\n"
                        f"{full_info}"
                    ),
                    "data": str(e),
                },
                "id": request_id,
            }
        )


mcp.registry.dispatch = dispatch_proxy


class ProxyHttpRequestHandler(McpHttpRequestHandler):
    def do_GET(self):
        parsed = urlparse(self.path)
        if _OUTPUT_PATH_RE.match(parsed.path):
            if not self._check_api_request():
                return
            try:
                status, _, response_headers, body = _proxy_output_download(parsed.path)
            except Exception as e:
                self.send_error(502, f"Failed to proxy output download: {e}")
                return

            self.send_response(status)
            for header, value in response_headers:
                if header.lower() == "transfer-encoding":
                    continue
                self.send_header(header, value)
            self.send_cors_headers()
            self.end_headers()
            self.wfile.write(body)
            return
        super().do_GET()


DEFAULT_IDA_RPC = f"http://{IDA_HOST}:{IDA_PORT}"


def _resolve_ida_rpc(args) -> None:
    """Resolve the IDA RPC target: explicit --ida-rpc, or auto-discovery."""
    global IDA_HOST, IDA_PORT, _ida_rpc_selected

    if args.ida_rpc is not None:
        # Explicit --ida-rpc: use directly (backwards compatible)
        ida_rpc = urlparse(args.ida_rpc)
        if ida_rpc.hostname is None or ida_rpc.port is None:
            raise Exception(f"Invalid IDA RPC server: {args.ida_rpc}")
        IDA_HOST = ida_rpc.hostname
        IDA_PORT = ida_rpc.port
        _ida_rpc_selected = True

        # Preserve ?ext= query param so proxy requests include the extensions
        ext_value = parse_qs(ida_rpc.query).get("ext", [""])[0]
        if ext_value:
            mcp._enabled_extensions.data = set(ext_value.split(","))

        set_ida_rpc(IDA_HOST, IDA_PORT)
        return

    # Auto-discover running IDA instances
    instances = discover_instances()
    _ida_rpc_selected = bool(instances)
    if len(instances) == 0:
        print(
            f"[MCP] No IDA instances discovered, using default {IDA_HOST}:{IDA_PORT}",
            file=sys.stderr,
        )
    elif len(instances) == 1:
        inst = instances[0]
        IDA_HOST = inst["host"]
        IDA_PORT = inst["port"]
        print(
            f"[MCP] Auto-connected to: {inst['binary']} at {IDA_HOST}:{IDA_PORT}",
            file=sys.stderr,
        )
    else:
        print(f"[MCP] Found {len(instances)} IDA instances:", file=sys.stderr)
        for i, inst in enumerate(instances):
            print(f"  [{i}] {inst['binary']} at {inst['host']}:{inst['port']}", file=sys.stderr)
        inst = instances[0]
        IDA_HOST = inst["host"]
        IDA_PORT = inst["port"]
        print(
            f"[MCP] Auto-selected: {inst['binary']}. "
            "Pass --ida-rpc http://host:port to override.",
            file=sys.stderr,
        )

    set_ida_rpc(IDA_HOST, IDA_PORT)


def main():
    global IDA_HOST, IDA_PORT

    parser = argparse.ArgumentParser(description="IDA Pro MCP Server")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--install",
        nargs="?",
        const="",
        default=None,
        metavar="TARGETS",
        help="Install the MCP Server and IDA plugin. "
        "The IDA plugin is installed immediately. "
        "Optionally specify comma-separated client targets (e.g., 'claude,cursor'). "
        "Without targets, an interactive selector is shown.",
    )
    parser.add_argument(
        "--uninstall",
        nargs="?",
        const="",
        default=None,
        metavar="TARGETS",
        help="Uninstall the MCP Server and IDA plugin. "
        "The IDA plugin is uninstalled immediately. "
        "Optionally specify comma-separated client targets. "
        "Without targets, an interactive selector is shown.",
    )
    parser.add_argument(
        "--allow-ida-free",
        action="store_true",
        help="Allow installation despite IDA Free being installed",
    )
    parser.add_argument(
        "--transport",
        type=str,
        default=None,
        help="MCP transport for install: 'streamable-http' (default), 'stdio', or 'sse'. "
        "For running: use stdio (default) or pass a URL (e.g., http://127.0.0.1:8744[/mcp|/sse])",
    )
    parser.add_argument(
        "--scope",
        type=str,
        choices=["global", "project"],
        default=None,
        help="Installation scope: 'project' (current directory, default) or 'global' (user-level)",
    )
    parser.add_argument(
        "--ida-rpc",
        type=str,
        default=None,
        help=f"IDA RPC server (default: auto-discover, fallback: {DEFAULT_IDA_RPC})",
    )
    parser.add_argument(
        "--config", action="store_true", help="Generate MCP config JSON"
    )
    parser.add_argument(
        "--list-clients",
        action="store_true",
        help="List all available MCP client targets",
    )
    args = parser.parse_args()

    # Handle --list-clients independently
    if args.list_clients:
        list_available_clients()
        return

    # Resolve IDA RPC target (explicit or auto-discovery)
    _resolve_ida_rpc(args)

    is_install = args.install is not None
    is_uninstall = args.uninstall is not None

    # Validate flag combinations
    if args.scope and not (is_install or is_uninstall):
        print("--scope requires --install or --uninstall")
        return

    if is_install and is_uninstall:
        print("Cannot install and uninstall at the same time")
        return

    if is_install or is_uninstall:
        run_install_command(
            uninstall=is_uninstall,
            targets_str=args.install if is_install else args.uninstall,
            args=args,
        )
        return

    if args.config:
        print_mcp_config()
        return

    try:
        transport = args.transport or "stdio"
        if transport == "stdio":
            mcp.stdio()
        else:
            url = urlparse(transport)
            if url.hostname is None or url.port is None:
                raise Exception(f"Invalid transport URL: {args.transport}")
            # NOTE: npx -y @modelcontextprotocol/inspector for debugging
            mcp.serve(url.hostname, url.port, request_handler=ProxyHttpRequestHandler)
            input("Server is running, press Enter or Ctrl+C to stop.")
    except (KeyboardInterrupt, EOFError):
        pass


if __name__ == "__main__":
    main()
