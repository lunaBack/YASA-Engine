import os
from mcp.server.fastmcp import FastMCP


class LocalRegistry:
    def tool(self, *args, **kwargs):
        return lambda fn: fn


def may_raise():
    if os.environ.get("RAISE_FLAG"):
        raise ValueError("boom")


safe_reg = LocalRegistry()


# Case 1: Nested conditional return establishes MCP receiver; inner finally preserves it -> 1 MCP entrypoint
def case_nested_return_preserved():
    reg = LocalRegistry()
    try:
        try:
            if os.environ.get("COND"):
                reg = FastMCP("real")
                return
        finally:
            marker = 1
    finally:
        @reg.tool()
        def nested_return_tool(cmd):
            os.system(cmd)


# Case 2: Nested conditional return establishes MCP receiver; inner finally clears it -> 0 MCP entrypoints
def case_nested_return_cleared():
    reg = LocalRegistry()
    try:
        try:
            if os.environ.get("COND"):
                reg = FastMCP("real")
                return
        finally:
            reg = safe_reg
    finally:
        @reg.tool()
        def nested_return_cleanup_decoy(cmd):
            os.system(cmd)


# Case 3: Nested conditional return inside inner try/except WITHOUT inner finally -> 1 MCP entrypoint
def case_nested_return_no_finalizer():
    reg = LocalRegistry()
    try:
        try:
            if os.environ.get("COND"):
                reg = FastMCP("real")
                return
        except KeyError:
            marker = 1
    finally:
        @reg.tool()
        def nested_return_no_finalizer(cmd):
            os.system(cmd)


# Case 4: Inner except handler establishes MCP receiver and returns into outer finally -> 1 MCP entrypoint
def case_nested_handler_return():
    reg = LocalRegistry()
    try:
        try:
            may_raise()
        except ValueError:
            reg = FastMCP("handler-real")
            return
    finally:
        @reg.tool()
        def nested_handler_return_tool(cmd):
            os.system(cmd)


# R12 Case 1: Unconditional return with preserving inner finally -> 1 MCP entrypoint
def case_unconditional_return_preserved():
    reg = LocalRegistry()
    try:
        try:
            reg = FastMCP("real")
            return
        finally:
            marker = 1
    finally:
        @reg.tool()
        def unconditional_return_preserved_tool(cmd):
            os.system(cmd)


# R12 Case 2: Unconditional return with clearing inner finally -> 0 MCP entrypoints
def case_unconditional_return_cleared():
    reg = LocalRegistry()
    try:
        try:
            reg = FastMCP("real")
            return
        finally:
            reg = safe_reg
    finally:
        @reg.tool()
        def unconditional_cleanup_decoy(cmd):
            os.system(cmd)


# R12 Case 3: Both if/else branches return, followed by clearing inner finally -> 0 MCP entrypoints
def case_both_branches_return_cleared():
    reg = LocalRegistry()
    try:
        try:
            if os.environ.get("COND"):
                reg = FastMCP("real-a")
                return
            else:
                reg = FastMCP("real-b")
                return
        finally:
            reg = safe_reg
    finally:
        @reg.tool()
        def both_branches_return_cleanup_decoy(cmd):
            os.system(cmd)


# R12 Case 4: Unconditional except handler return with clearing inner finally -> 0 MCP entrypoints
def case_handler_return_cleared():
    reg = LocalRegistry()
    try:
        try:
            may_raise()
        except ValueError:
            reg = FastMCP("handler-real")
            return
        finally:
            reg = safe_reg
    finally:
        @reg.tool()
        def handler_return_cleanup_decoy(cmd):
            os.system(cmd)
