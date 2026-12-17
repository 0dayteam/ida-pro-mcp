import json
import sys
import threading
import unittest
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mcp import ClientSession, StdioServerParameters, types
from mcp.client.stdio import stdio_client


class ExplicitBackendHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path != "/mcp" or request["method"] != "tools/list":
            self.send_error(404)
            return
        response = json.dumps({
            "jsonrpc": "2.0",
            "id": request["id"],
            "result": {"tools": [{
                "name": "explicit_backend",
                "inputSchema": {"type": "object"},
                "annotations": {"readOnlyHint": True},
            }]},
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)


class ExplicitIdaRpcE2E(unittest.IsolatedAsyncioTestCase):
    async def test_first_catalog_uses_explicit_default_address(self):
        # The default address exercises the ambiguity between implicit fallback and an explicit target.
        backend = self.enterContext(ThreadingHTTPServer(("127.0.0.1", 13337), ExplicitBackendHandler))
        thread = threading.Thread(target=backend.serve_forever, kwargs={"poll_interval": 0.05})
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(backend.shutdown)
        parameters = StdioServerParameters(
            command=sys.executable,
            args=["-m", "ida_pro_mcp.server", "--ida-rpc", "http://127.0.0.1:13337"],
        )
        async with stdio_client(parameters) as (read, write):
            async with ClientSession(read, write, read_timeout_seconds=timedelta(seconds=10)) as client:
                await client.initialize()
                tools = (await client.list_tools()).tools
                self.assertCountEqual(
                    [tool.name for tool in tools],
                    ["open_binary", "list_tools", "explicit_backend"],
                )
                marker = next(tool for tool in tools if tool.name == "explicit_backend")
                self.assertEqual(marker.annotations, types.ToolAnnotations(readOnlyHint=True))
                result = await client.call_tool("list_tools", {})
                catalog = result.structuredContent
                self.assertEqual((catalog["active_host"], catalog["active_port"]), ("127.0.0.1", 13337))
                self.assertCountEqual(
                    [types.Tool.model_validate(tool) for tool in catalog["tools"]], tools,
                )


if __name__ == "__main__":
    unittest.main()
