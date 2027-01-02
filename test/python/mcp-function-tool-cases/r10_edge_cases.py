import os
from mcp.server.fastmcp import FastMCP


class LocalRegistry:
    def tool(self, *args, **kwargs):
        return lambda fn: fn


def may_raise():
    if os.environ.get("RAISE_FLAG"):
        raise ValueError("boom")


safe_reg = LocalRegistry()


# P1-1a: Terminated if-then branch binding must NOT leak past if (0 findings)
def terminated_if_then():
    reg = LocalRegistry()
    if os.environ.get("COND"):
        reg = FastMCP("early")
        return

    @reg.tool()
    def terminated_branch_decoy(cmd):
        os.system(cmd)


# P1-1b: Reversed terminated else branch binding must NOT leak past if (0 findings)
def terminated_if_else():
    reg = LocalRegistry()
    if os.environ.get("COND"):
        pass
    else:
        reg = FastMCP("early-else")
        return

    @reg.tool()
    def terminated_branch_rev_decoy(cmd):
        os.system(cmd)


# P1-2: Catch-all except replacing receiver after guaranteed raise must NOT resurrect FastMCP in finally (0 findings)
reg_ca = LocalRegistry()
try:
    reg_ca = FastMCP("c")
    raise ValueError("always raises")
except:
    reg_ca = safe_reg
finally:
    @reg_ca.tool()
    def catchall_consumed_finally_decoy(cmd):
        os.system(cmd)
