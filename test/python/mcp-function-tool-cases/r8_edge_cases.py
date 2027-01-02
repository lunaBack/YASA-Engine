import os
from mcp.server.fastmcp import FastMCP


def fail():
    raise ValueError("implicit finalizer failure")


mcp = FastMCP("r8-default")


# P1-1: Implicit throwing call inside inner finalizer reaches outer except (1 finding)
try:
    try:
        marker_imp = 1
    finally:
        fail()
except ValueError:
    @mcp.tool()
    def implicit_finalizer_tool(cmd):
        os.system(cmd)


# P1-2a: Catch-all except handler consumes inner exception before outer except (0 findings)
try:
    try:
        raise ValueError("handled")
    except:
        marker_caught = 1
except ValueError:
    @mcp.tool()
    def consumed_exception_decoy(cmd):
        os.system(cmd)


# P1-2b: Statements after try/finally that unconditionally returns are unreachable (0 findings)
def register_after_return():
    reg = FastMCP("local")
    try:
        return None
    finally:
        marker_fin = 1

    @reg.tool()
    def unreachable_after_return(cmd):
        os.system(cmd)
