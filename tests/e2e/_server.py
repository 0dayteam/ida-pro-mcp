import json
import os
import sys
from pathlib import Path

from mcp import StdioServerParameters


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
