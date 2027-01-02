import os
from mcp.server.fastmcp import FastMCP


class LocalRegistry:
    def tool(self, *args, **kwargs):
        if len(args) == 1 and callable(args[0]) and not kwargs:
            return args[0]
        return lambda fn: fn


# Cross-collector invalidation: mcp reassigned to non-MCP LocalRegistry
mcp = FastMCP("demo")
mcp = LocalRegistry()


@mcp.tool()
def reassigned_mcp_cross_collector_decoy(cmd):
    os.system(cmd)
