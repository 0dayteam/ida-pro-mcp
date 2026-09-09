"""Explicit real-client regression test for open_binary and IDA analysis.

Run with IDA_MCP_E2E_BINARY pointing to an ELF file and
IDA_MCP_E2E_SYMBOL naming an exported function. The server is launched using
IDA_MCP_E2E_CONFIG (defaults to ~/.pi/agent/mcp.json), including its environment.
No separate IDADIR override is added by this test.
"""

import asyncio
import json
import os
import subprocess
import unittest
from datetime import timedelta
from pathlib import Path

from jsonschema import Draft202012Validator
from mcp import ClientSession, StdioServerParameters, types
from mcp.client.stdio import stdio_client


class OpenBinaryE2E(unittest.IsolatedAsyncioTestCase):
    async def test_open_and_analyze(self):
        binary = Path(os.environ["IDA_MCP_E2E_BINARY"]).resolve(strict=True)
        symbol = os.environ["IDA_MCP_E2E_SYMBOL"]
        symbols = subprocess.check_output(
            ["readelf", "--wide", "--dyn-syms", str(binary)], text=True
        )
        entry = next(
            line.split() for line in symbols.splitlines()
            if line.split() and line.split()[-1].split("@")[0] == symbol
        )
        expected_address = int(entry[1], 16)
        config = Path(os.environ.get("IDA_MCP_E2E_CONFIG", "~/.pi/agent/mcp.json")).expanduser()
        settings = json.loads(config.read_text())["mcpServers"]["ida-pro-mcp"]
        parameters = StdioServerParameters(
            command=settings["command"],
            args=settings.get("args", []),
            env={**os.environ, **settings.get("env", {})},
            cwd=settings.get("cwd"),
        )
        catalog_changed = asyncio.Event()

        async def on_message(message):
            if isinstance(message, types.ServerNotification) and isinstance(message.root, types.ToolListChangedNotification):
                catalog_changed.set()

        async with stdio_client(parameters) as (read, write):
            async with ClientSession(read, write, read_timeout_seconds=timedelta(seconds=120), message_handler=on_message) as client:
                await client.initialize()
                catalog = await client.list_tools()
                schema = next(t.outputSchema for t in catalog.tools if t.name == "open_binary")
                validator = Draft202012Validator(schema)

                # Reproduce the reported string-valued error schema failure.
                missing = str(binary.with_name("__ida_mcp_e2e_missing__.so"))
                self.assertFalse(Path(missing).exists())
                error_result = await client.call_tool("open_binary", {"input_path": missing})
                validator.validate(error_result.structuredContent)
                self.assertEqual(error_result.structuredContent["error"], f"Input file not found: {missing}")

                result = await client.call_tool("open_binary", {
                    "input_path": str(binary),
                    "run_auto_analysis": True,
                    "session_id": "ida-mcp-e2e",
                })
                validator.validate(result.structuredContent)
                opened = result.structuredContent
                self.assertFalse(result.isError, opened)
                self.assertTrue(opened.get("success"), opened)
                database = opened["session"]["session_id"]
                self.assertEqual(Path(opened["session"]["input_path"]).resolve(), binary)
                print(json.dumps({"event": "binary_opened", "session": opened["session"], "warmup": opened["warmup"]}), flush=True)

                await asyncio.wait_for(catalog_changed.wait(), timeout=2)
                tools = {t.name: t for t in (await client.list_tools()).tools}
                for name in ("lookup_funcs", "decompile", "server_health"):
                    self.assertIn(name, tools)

                health = await client.call_tool("server_health", {"database": database})
                Draft202012Validator(tools["server_health"].outputSchema).validate(health.structuredContent)
                self.assertFalse(health.isError, health)
                self.assertEqual(health.structuredContent["module"], binary.name)
                self.assertTrue(health.structuredContent["auto_analysis_ready"], health)

                lookup = await client.call_tool("lookup_funcs", {"queries": symbol, "database": database})
                Draft202012Validator(tools["lookup_funcs"].outputSchema).validate(lookup.structuredContent)
                self.assertFalse(lookup.isError, lookup)
                item = lookup.structuredContent["result"][0]
                self.assertIsNone(item["error"], item)
                self.assertEqual(int(item["fn"]["addr"], 16), expected_address)

                decompiled = await client.call_tool("decompile", {"addr": symbol, "database": database})
                Draft202012Validator(tools["decompile"].outputSchema).validate(decompiled.structuredContent)
                self.assertFalse(decompiled.isError, decompiled)
                self.assertNotIn("error", decompiled.structuredContent)
                self.assertIn(symbol, decompiled.structuredContent["code"])
                print(json.dumps({"event": "analysis_verified", "lookup": item, "decompile": decompiled.structuredContent}), flush=True)


if __name__ == "__main__":
    unittest.main()
