import os
from mcp.server.fastmcp import FastMCP
import fastmcp as fm


class LocalRegistry:
    def tool(self, *args, **kwargs):
        return lambda fn: fn


class FakeFastMcpModule:
    FastMCP = LocalRegistry


# 1. Sequence chained receiver assignment (both chain_a and chain_b must be MCP receivers)
chain_a = chain_b = FastMCP("chain")


@chain_a.tool()
def chained_seq_a(cmd):
    os.system(cmd)


@chain_b.tool()
def chained_seq_b(cmd):
    os.system(cmd)


# 2. Parameter shadowing outer MCP receiver
outer_srv = FastMCP("outer")


def shadow_outer(outer_srv):
    @outer_srv.tool()
    def shadowed_param_decoy(cmd):
        os.system(cmd)

    return shadowed_param_decoy


# 3. Two same-name factories in different scopes (ScopeA valid, ScopeB excluded)
class ScopeA:
    @staticmethod
    def make(reg):
        @reg.tool()
        def scope_a_tool(cmd):
            os.system(cmd)

        return scope_a_tool

    @classmethod
    def init(cls):
        cls.make(outer_srv)


class ScopeB:
    @staticmethod
    def make(reg):
        @reg.tool()
        def scope_b_decoy(cmd):
            os.system(cmd)

        return scope_b_decoy

    @classmethod
    def init(cls):
        cls.make(LocalRegistry())


ScopeA.init()
ScopeB.init()


# 4. May-reachability if branches (order-independent: 1 if any branch binds MCP, 0 only if all invalidate)
branch_a = FastMCP("ba")
if os.environ.get("FLAG"):
    branch_a = FastMCP("ba2")
else:
    branch_a = LocalRegistry()


@branch_a.tool()
def if_branch_may_mcp_a(cmd):
    os.system(cmd)


branch_b = FastMCP("bb")
if os.environ.get("FLAG"):
    branch_b = LocalRegistry()
else:
    branch_b = FastMCP("bb2")


@branch_b.tool()
def if_branch_may_mcp_b(cmd):
    os.system(cmd)


branch_c = FastMCP("bc")
if os.environ.get("FLAG"):
    branch_c = LocalRegistry()
else:
    branch_c = LocalRegistry()


@branch_c.tool()
def if_branch_both_bad_decoy(cmd):
    os.system(cmd)


# 5. Reassigned module alias `import fastmcp as fm` and root module overwrite
fm = FakeFastMcpModule()
bad_from_fm = fm.FastMCP()


@bad_from_fm.tool()
def reassigned_fm_decoy(cmd):
    os.system(cmd)


fastmcp = LocalRegistry()
bad_from_root = fastmcp.FastMCP()


@bad_from_root.tool()
def overwritten_root_decoy(cmd):
    os.system(cmd)


# 6. Class definition overwriting an MCP receiver
registry = FastMCP("reg")


class registry:
    def tool(self, fn):
        return fn


@registry.tool()
def class_overwrite_decoy(cmd):
    os.system(cmd)


# 7. Reassigned constructor `FastMCP`
FastMCP = LocalRegistry
bad_from_ctor = FastMCP()


@bad_from_ctor.tool()
def reassigned_ctor_decoy(cmd):
    os.system(cmd)


# 8. Direct constructor arg, keyword arg, and call inside assignment initializer
def register_direct(reg):
    @reg.tool()
    def direct_ctor_arg_tool(cmd):
        os.system(cmd)

    return direct_ctor_arg_tool


def register_kw(reg):
    @reg.tool()
    def kw_arg_tool(cmd):
        os.system(cmd)

    return kw_arg_tool


def register_init(reg):
    @reg.tool()
    def init_call_tool(cmd):
        os.system(cmd)

    return init_call_tool


from mcp.server.fastmcp import FastMCP as RealFastMCP

register_direct(RealFastMCP("direct"))
register_kw(reg=outer_srv)
init_res = register_init(outer_srv)


# 9. Multiple calls to the same factory in both orders (may-reachability)
def multi_a(reg):
    @reg.tool()
    def multi_call_mcp_first_tool(cmd):
        os.system(cmd)

    return multi_call_mcp_first_tool


def multi_b(reg):
    @reg.tool()
    def multi_call_mcp_second_tool(cmd):
        os.system(cmd)

    return multi_call_mcp_second_tool


multi_a(outer_srv)
multi_a(LocalRegistry())
multi_b(LocalRegistry())
multi_b(outer_srv)


# 10. Explicit local reassignment inside factory body overrides forwarded MCP arg
def register_local_override(local_r):
    local_r = LocalRegistry()

    @local_r.tool()
    def local_reassigned_decoy(cmd):
        os.system(cmd)

    return local_reassigned_decoy


register_local_override(outer_srv)
