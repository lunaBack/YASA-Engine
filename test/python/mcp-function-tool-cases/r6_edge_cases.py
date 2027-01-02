import os
from mcp.server.fastmcp import FastMCP


class LocalRegistry:
    def tool(self, *args, **kwargs):
        return lambda fn: fn


def may_raise():
    if os.environ.get("RAISE_FLAG"):
        raise ValueError("boom")


mcp = FastMCP("r6-default")


# P1-1a: Uncaught exception inside try must NOT pollute normal continuation after try/except
reg_a = LocalRegistry()
try:
    reg_a = FastMCP("tmp")
    may_raise()
    reg_a = LocalRegistry()
except KeyError:
    reg_a = LocalRegistry()


@reg_a.tool()
def after_try_decoy(cmd):
    os.system(cmd)


# P1-1b: Throwing IfStatement.test with deterministic body -> reachable in except (1 finding)
cond_exc_reg = FastMCP("cond-exc")
try:
    if may_raise():
        marker = 1
    cond_exc_reg = LocalRegistry()
except ValueError:
    @cond_exc_reg.tool()
    def condition_exception_tool(cmd):
        os.system(cmd)


# P1-1c: Inner finally deterministically replacing receiver cleans outer uncaught exception state (0 findings)
fin_reg = LocalRegistry()
safe_reg_r6 = LocalRegistry()
try:
    try:
        fin_reg = FastMCP("inner")
        may_raise()
    finally:
        fin_reg = safe_reg_r6
except ValueError:
    @fin_reg.tool()
    def inner_fin_replaced_decoy(cmd):
        os.system(cmd)


# P1-1d: Unreachable except handler with default @mcp.tool() must be suppressed across MCP and FunctionTool (0 findings)
try:
    marker_ok = 1
except ValueError:
    @mcp.tool()
    def unreachable_default_tool(cmd):
        os.system(cmd)


# P1-2a: Explicit local MCP binding inside factory must NOT be erased by non-MCP caller arg (1 finding)
def register_local_mcp(reg):
    reg = FastMCP("local")

    @reg.tool()
    def local_mcp_tool(cmd):
        os.system(cmd)

    return local_mcp_tool


register_local_mcp(LocalRegistry())


# P1-2b: Outer bodyInvalidated same-named variable must NOT leak into fresh factory parameter (1 finding)
shared_reg = LocalRegistry()


def register_fresh_param(shared_reg):
    @shared_reg.tool()
    def fresh_param_tool(cmd):
        os.system(cmd)

    return fresh_param_tool


register_fresh_param(FastMCP("fresh"))
