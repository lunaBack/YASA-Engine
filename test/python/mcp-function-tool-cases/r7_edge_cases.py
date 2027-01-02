import os
from mcp.server.fastmcp import FastMCP


def may_raise():
    if os.environ.get("RAISE_FLAG"):
        raise ValueError("boom")
    return 1


mcp = FastMCP("r7-default")


# P1-1a: ImportExpression inside try must be treated as potentially throwing (1 finding)
try:
    import optional_backend  # noqa: F401
except ImportError:
    @mcp.tool()
    def fallback_tool(cmd):
        os.system(cmd)


# P1-1b: Nested throwing call inside BinaryOperation condition (1 finding)
try:
    if may_raise() == 1:
        marker = 1
except ValueError:
    @mcp.tool()
    def comparison_fallback(cmd):
        os.system(cmd)


# P1-2: Explicit ThrowStatement inside inner finally reaches outer except (1 finding)
try:
    try:
        marker_inner = 1
    finally:
        raise ValueError("finalizer")
except ValueError:
    @mcp.tool()
    def finalizer_exception_tool(cmd):
        os.system(cmd)
