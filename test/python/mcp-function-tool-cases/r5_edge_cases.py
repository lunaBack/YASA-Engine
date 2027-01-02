import os
from mcp.server.fastmcp import FastMCP


class LocalRegistry:
    def tool(self, *args, **kwargs):
        return lambda fn: fn


class Holder:
    def __init__(self):
        self.registry = LocalRegistry()


def may_raise():
    if os.environ.get("RAISE_FLAG"):
        raise ValueError("boom")


real_mcp = FastMCP("r5")


# P1-1a: MCP bound before throwing call, replaced afterward -> reachable in except AND finally
try_reg = LocalRegistry()
try:
    try_reg = FastMCP("real-try")
    may_raise()
    try_reg = LocalRegistry()
except ValueError:
    @try_reg.tool()
    def try_ex_mcp(cmd):
        os.system(cmd)
finally:
    @try_reg.tool()
    def try_fin_mcp(cmd):
        os.system(cmd)


# P1-1b: Conditional MCP before throwing call -> reachable in except
cond_try_reg = LocalRegistry()
try:
    if os.environ.get("COND_FLAG"):
        cond_try_reg = FastMCP("cond-try")
    may_raise()
    cond_try_reg = LocalRegistry()
except ValueError:
    @cond_try_reg.tool()
    def try_cond_ex_mcp(cmd):
        os.system(cmd)


# P1-1c: All reachable bindings in try are non-MCP -> 0 findings in except
bad_try_reg = LocalRegistry()
try:
    bad_try_reg = LocalRegistry()
    may_raise()
except ValueError:
    @bad_try_reg.tool()
    def try_all_bad_ex_decoy(cmd):
        os.system(cmd)


# P1-1d: Deterministic non-throwing replacement with no throwing statements -> unreachable handler skipped (0 findings)
det_try_reg = FastMCP("det-try")
try:
    det_try_reg = 1
except ValueError:
    @det_try_reg.tool()
    def try_unreachable_ex_decoy(cmd):
        os.system(cmd)


# P1-2a: Unconditional reassignment before decorator -> 0 findings
def factory_reassign_before(reg):
    reg = LocalRegistry()

    @reg.tool()
    def factory_before_decoy(cmd):
        os.system(cmd)

    return factory_before_decoy


factory_reassign_before(real_mcp)


# P1-2b: Reassignment AFTER decorator -> 1 finding
def factory_reassign_after(reg):
    @reg.tool()
    def factory_after_tool(cmd):
        os.system(cmd)

    reg = LocalRegistry()
    return factory_after_tool


factory_reassign_after(real_mcp)


# P1-2c: Conditional reassignment before decorator -> 1 finding (may-reachability)
def factory_cond_reassign(reg):
    if os.environ.get("FLAG"):
        reg = LocalRegistry()

    @reg.tool()
    def factory_cond_tool(cmd):
        os.system(cmd)

    return factory_cond_tool


factory_cond_reassign(real_mcp)


# P1-2d: Both branches overwrite before decorator -> 0 findings
def factory_both_branches_overwrite(reg):
    if os.environ.get("FLAG"):
        reg = LocalRegistry()
    else:
        reg = LocalRegistry()

    @reg.tool()
    def factory_both_bad_decoy(cmd):
        os.system(cmd)

    return factory_both_bad_decoy


factory_both_branches_overwrite(real_mcp)


# P1-2e: Intermediate nested function parameter shadows outer factory parameter -> 0 findings
def outer_factory(reg):
    def inner_shadow(reg):
        @reg.tool()
        def nested_param_shadow_decoy(cmd):
            os.system(cmd)

        return nested_param_shadow_decoy

    return inner_shadow(LocalRegistry())


outer_factory(real_mcp)


# P1-2f: Bound @classmethod def make(cls, reg) positional arg offset -> 1 finding
class ClassMethodScope:
    @classmethod
    def make(cls, reg):
        @reg.tool()
        def classmethod_factory_tool(cmd):
            os.system(cmd)

        return classmethod_factory_tool


ClassMethodScope.make(real_mcp)


# P1-3: Prefix invalidation when replacing receiver root -> 0 findings
holder = Holder()
holder.registry = FastMCP("real-holder")
holder = Holder()


@holder.registry.tool()
def stale_receiver_decoy(cmd):
    os.system(cmd)
