"""Explicit regression: a native call retaining the GIL must not wedge MCP.

Run: uv run --python 3.12 python tests/e2e/eval_timeout.py
Uses the local ida-pro-mcp client configuration and a private fixture copy.
"""

import json
import os
import shutil
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


class EvalTimeoutE2E(unittest.IsolatedAsyncioTestCase):
    async def test_native_timeout_and_reopen(self):
        root = Path(__file__).resolve().parents[2]
        config = Path(os.environ.get("IDA_MCP_E2E_CONFIG", "~/.pi/agent/mcp.json")).expanduser()
        settings = json.loads(config.read_text())["mcpServers"]["ida-pro-mcp"]
        parameters = StdioServerParameters(
            command=settings["command"], args=settings.get("args", []),
            env={**os.environ, **settings.get("env", {})}, cwd=settings.get("cwd"),
        )
        with tempfile.TemporaryDirectory(prefix="eval-timeout-", dir=root / "tests") as directory:
            binary = Path(directory) / "sample.elf"
            shutil.copyfile(root / "tests" / "crackme03.elf", binary)
            async with stdio_client(parameters) as (read, write):
                async with ClientSession(read, write, read_timeout_seconds=timedelta(seconds=90)) as client:
                    await client.initialize()
                    opened = await client.call_tool("open_binary", {"input_path": str(binary)})
                    self.assertTrue(opened.structuredContent.get("success"), opened)
                    database = opened.structuredContent["session"]["session_id"]
                    try:
                        # Also cover the previously ignored >30s eval override.
                        slow = await client.call_tool("py_eval", {
                            "database": database, "code": "import time; time.sleep(31); 42", "timeout_sec": 40,
                        })
                        self.assertEqual(slow.structuredContent, {"result": "42", "stdout": "", "stderr": ""})
                        loop = await client.call_tool("py_eval", {
                            "database": database, "code": "while True:\n    pass", "timeout_sec": 0.1,
                        })
                        self.assertIn("Tool timed out after 0.10s", loop.structuredContent["stderr"])
                        # PyDLL retains the GIL, matching the captured Hex-Rays
                        # native stack; Python Timer and HTTP threads cannot run.
                        wedged = await client.call_tool("py_eval", {
                            "database": database, "code": "import ctypes; ctypes.PyDLL('libc.so.6').sleep(120)",
                            "timeout_sec": 0.1,
                        })
                        self.assertTrue(wedged.isError, wedged)
                        error = json.loads(wedged.content[0].text)
                        self.assertTrue(error["terminated"], error)
                        self.assertIn("Reopen the binary", error["error"])
                        listed = await client.call_tool("idb_list", {})
                        self.assertNotIn(database, [s["session_id"] for s in listed.structuredContent["sessions"]])
                        reopened = await client.call_tool("open_binary", {"input_path": str(binary)})
                        self.assertTrue(reopened.structuredContent.get("success"), reopened)
                        database = reopened.structuredContent["session"]["session_id"]
                        healthy = await client.call_tool("py_eval", {"database": database, "code": "40 + 2"})
                        self.assertEqual(healthy.structuredContent, {"result": "42", "stdout": "", "stderr": ""})
                    finally:
                        await client.call_tool("idb_close", {"database": database, "save": False})


if __name__ == "__main__":
    unittest.main()
