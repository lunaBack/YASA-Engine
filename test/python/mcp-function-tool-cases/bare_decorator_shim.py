"""
Runnable syntactic-compatibility fixture for bare @mcp.tool and @server.call_tool decorators.
Official MCP SDK v1.12.4 requires parentheses on FastMCP.tool() and Server.call_tool(),
while custom wrappers/shims may accept bare decorator syntax.
"""
import os


class BareMcpShim:
    def tool(self, *args, **kwargs):
        if len(args) == 1 and callable(args[0]) and not kwargs:
            return args[0]
        return lambda fn: fn

    def call_tool(self, *args, **kwargs):
        if len(args) == 1 and callable(args[0]) and not kwargs:
            return args[0]
        return lambda fn: fn


class BareSelfShim:
    def __init__(self):
        self.mcp = BareMcpShim()


# Runnable fallback when executed standalone outside an external MCP runtime.
if not globals().get("mcp"):
    mcp = BareMcpShim()
    server = BareMcpShim()
    self = BareSelfShim()


@mcp.tool
def bare_mcp_tool(cmd):
    os.system(cmd)


@server.call_tool
def call_tool_bare(cmd):
    os.system(cmd)


@self.mcp.tool
def chained_bare_tool(cmd):
    os.system(cmd)


@mcp.tool
@mcp.tool()
def dup_bare_mcp_tool(cmd):
    os.system(cmd)
