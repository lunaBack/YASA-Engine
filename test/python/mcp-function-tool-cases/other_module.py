import os
from mcp.server.fastmcp import FastMCP

other_mcp = FastMCP("other")


@other_mcp.tool()
def same_deco_a(cmd):
    os.system(cmd)
