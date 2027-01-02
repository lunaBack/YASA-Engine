import os
from mcp.server.fastmcp import FastMCP
from mcp.server.lowlevel import Server


class DummyDecorator:
    def tool(self, *args, **kwargs):
        if len(args) == 1 and callable(args[0]) and not kwargs:
            return args[0]
        return lambda fn: fn

    def call_tool(self, *args, **kwargs):
        if len(args) == 1 and callable(args[0]) and not kwargs:
            return args[0]
        return lambda fn: fn

    def helper(self, fn):
        return fn


class OtherRegistry:
    def call_tool(self, fn):
        return fn


class AppHolder:
    def __init__(self):
        self.server = Server("app-server")


class SelfHolder:
    def __init__(self):
        self.mcp = FastMCP("self-mcp")


mcp = FastMCP("demo")
server = Server("demo-server")
app = AppHolder()
self = SelfHolder()
other = DummyDecorator()
other.registry = OtherRegistry()


@mcp.tool()
def sync_mcp_tool(cmd):
    os.system(cmd)


@mcp.tool()
async def async_mcp_tool(cmd):
    os.system(cmd)


@server.call_tool()
async def call_tool_official(name, arguments):
    cmd = arguments["cmd"]
    os.system(cmd)
    return []


@self.mcp.tool()
def chained_self_mcp_tool(cmd):
    os.system(cmd)


@app.server.call_tool()
async def chained_app_server_call_tool(name, arguments):
    cmd = arguments["cmd"]
    os.system(cmd)
    return []


@mcp.tool()
@mcp.tool()
def dup_mcp_tool(cmd):
    os.system(cmd)


def register_tools(local_mcp):
    @local_mcp.tool()
    def nested_mcp_tool(cmd):
        os.system(cmd)

    return nested_mcp_tool


register_tools(mcp)


class MyMcpServer:
    @mcp.tool()
    def method_mcp_tool(self, cmd):
        os.system(cmd)

    @classmethod
    @mcp.tool()
    def cls_mcp_tool(cls, cmd):
        os.system(cmd)

    @staticmethod
    def plain_static(cmd):
        os.system(cmd)


if True:
    @mcp.tool()
    def cond_mcp_tool(cmd):
        os.system(cmd)


try:
    @mcp.tool()
    def try_mcp_tool(cmd):
        os.system(cmd)

    raise RuntimeError("trigger fallback handler")
except Exception:
    @mcp.tool()
    def except_mcp_tool(cmd):
        os.system(cmd)
finally:
    @mcp.tool()
    def finally_mcp_tool(cmd):
        os.system(cmd)


@other.helper
def helper_fn(cmd):
    os.system(cmd)


@other.registry.call_tool
def unrelated_call_tool_decoy(cmd):
    os.system(cmd)
