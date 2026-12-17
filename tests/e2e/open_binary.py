"""Run explicitly: uv run --frozen python tests/e2e/open_binary.py.

Set IDADIR for the local IDA installation. IDA_MCP_E2E_BINARY and
IDA_MCP_E2E_SYMBOL can override the ELF fixture and function. An optional
IDA_MCP_E2E_CONFIG must point to a proxy configured without a running GUI.
"""

import asyncio
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path

from jsonschema import Draft202012Validator
from mcp import ClientSession, types
from mcp.client.stdio import stdio_client

from _server import close_private_database, proxy_parameters


class OpenBinaryE2E(unittest.IsolatedAsyncioTestCase):
    async def test_open_and_analyze(self):
        tests_dir = Path(__file__).resolve().parents[1]
        workdir = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="e2e-work-", dir=tests_dir)))
        source = Path(os.environ.get("IDA_MCP_E2E_BINARY", tests_dir / "crackme03.elf")).resolve(strict=True)
        binary = workdir / source.name
        shutil.copyfile(source, binary)
        symbol = os.environ.get("IDA_MCP_E2E_SYMBOL", "main")
        symbols = subprocess.check_output(
            ["readelf", "--wide", "--syms", str(binary)], text=True
        )
        entry = next(
            fields for line in symbols.splitlines()
            if len(fields := line.split()) >= 8 and fields[3] == "FUNC"
            and fields[6] != "UND" and fields[7].split("@")[0] == symbol
        )
        expected_address = int(entry[1], 16)
        catalog_changed = asyncio.Event()

        async def on_message(message):
            if isinstance(message, types.ServerNotification) and isinstance(message.root, types.ToolListChangedNotification):
                catalog_changed.set()

        async with stdio_client(proxy_parameters(workdir)) as (read, write):
            async with ClientSession(read, write, read_timeout_seconds=timedelta(seconds=120), message_handler=on_message) as client:
                await client.initialize()
                tools = {tool.name: tool for tool in (await client.list_tools()).tools}
                self.assertLessEqual({"open_binary", "idb_list", "lookup_funcs"}, tools.keys())
                empty = await client.call_tool("idb_list", {})
                self.assertEqual(empty.structuredContent["sessions"], [])
                schema = tools["open_binary"].outputSchema
                validator = Draft202012Validator(schema)

                # Reproduce the reported string-valued error schema failure.
                missing = str(binary.with_name("__ida_mcp_e2e_missing__.so"))
                self.assertFalse(Path(missing).exists())
                error_result = await client.call_tool("open_binary", {"input_path": missing})
                validator.validate(error_result.structuredContent)
                self.assertEqual(error_result.structuredContent["error"], f"Input file not found: {missing}")

                async with close_private_database(client, binary):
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
                    for name in ("decompile", "server_health"):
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
