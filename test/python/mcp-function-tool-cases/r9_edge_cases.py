import os
from mcp.server.fastmcp import FastMCP


class LocalRegistry:
    def tool(self, *args, **kwargs):
        return lambda fn: fn


def may_raise():
    if os.environ.get("RAISE_FLAG"):
        raise ValueError("boom")


mcp = FastMCP("r9-default")


# P1-1a: Statements after try: ... finally: return are unreachable (0 findings)
def register_after_finally_return():
    try:
        marker = 1
    finally:
        return

    @mcp.tool()
    def unreachable_after_finally_return(cmd):
        os.system(cmd)


# P1-1b: finally return swallows pending exception before outer except (0 findings)
def register_swallowed():
    try:
        try:
            raise ValueError("pending")
        finally:
            return
    except ValueError:
        @mcp.tool()
        def swallowed_exception_decoy(cmd):
            os.system(cmd)


# P1-2a: Terminating except handler (return) binding reaches finally (unit collector test)
# Note: YASA PythonAnalyzer does not index fclos for defs nested inside finally inside a def.
def register_handler_return_finally():
    reg = LocalRegistry()
    try:
        may_raise()
    except ValueError:
        reg = FastMCP("h")
        return
    finally:
        @reg.tool()
        def handler_return_finally_tool(cmd):
            os.system(cmd)


register_handler_return_finally()


# P1-2b: Terminating except handler (raise) binding reaches module-level finally (real E2E finding)
reg_raise = LocalRegistry()
try:
    try:
        may_raise()
    except ValueError:
        reg_raise = FastMCP("hr")
        raise ValueError("rethrow")
    finally:
        @reg_raise.tool()
        def handler_raise_finally_tool(cmd):
            os.system(cmd)
except ValueError:
    pass
