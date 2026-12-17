import json
import os
import sys
from contextlib import asynccontextmanager
from pathlib import Path

from mcp import ClientSession, StdioServerParameters


def proxy_parameters(home: Path) -> StdioServerParameters:
    config = os.environ.get("IDA_MCP_E2E_CONFIG")
    if config:
        settings = json.loads(Path(config).expanduser().read_text())["mcpServers"]["ida-pro-mcp"]
        return StdioServerParameters(
            command=settings["command"], args=settings.get("args", []),
            env={**os.environ, **settings.get("env", {})}, cwd=settings.get("cwd"),
        )

    # Isolate MCP discovery without hiding the local IDA license and settings.
    return StdioServerParameters(
        command=sys.executable,
        args=["-m", "ida_pro_mcp.server"],
        env={
            **os.environ,
            "IDAUSR": os.environ.get("IDAUSR", str(Path.home() / ".idapro")),
            "HOME": str(home),
            "APPDATA": str(home),
        },
    )


@asynccontextmanager
async def close_private_database(client: ClientSession, binary: Path):
    try:
        yield
    finally:
        # An open may have succeeded even if its response failed validation.
        listed = await client.call_tool("idb_list", {})
        if listed.isError or listed.structuredContent is None or "sessions" not in listed.structuredContent:
            raise AssertionError(f"Could not list sessions for cleanup of {binary}: {listed}")
        for session in listed.structuredContent["sessions"]:
            if session["owned"] and Path(session["input_path"]).resolve() == binary.resolve():
                result = await client.call_tool("idb_close", {"database": session["session_id"], "save": False})
                if result.isError or (result.structuredContent or {}).get("success") is not True:
                    raise AssertionError(f"Could not close private database {binary}: {result}")
