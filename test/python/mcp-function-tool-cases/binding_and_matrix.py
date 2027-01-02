import os
from mcp.server.fastmcp import FastMCP
from mcp.server.lowlevel import Server as LowServer
import fastmcp as fm


class LocalRegistry:
    def tool(self, *args, **kwargs):
        if len(args) == 1 and callable(args[0]) and not kwargs:
            return args[0]
        return lambda fn: fn

    def call_tool(self, *args, **kwargs):
        if len(args) == 1 and callable(args[0]) and not kwargs:
            return args[0]
        return lambda fn: fn


bound_mcp = FastMCP("demo")
srv = LowServer("s")
alt = fm.FastMCP("a")
rebound = FastMCP("r")
rebound = LocalRegistry()


@bound_mcp.tool()
def bound_fastmcp_tool(cmd):
    os.system(cmd)


@srv.call_tool()
async def bound_lowlevel_tool(name, arguments):
    cmd = arguments["cmd"]
    os.system(cmd)
    return []


@alt.tool()
def bound_module_alias_tool(cmd):
    os.system(cmd)


@rebound.tool()
def rebound_receiver_decoy(cmd):
    os.system(cmd)


@bound_mcp.tool()
def plain_fn(cmd):
    os.system(cmd)


class ReceiverMatrix:
    @bound_mcp.tool()
    def inst_method(self, cmd):
        os.system(cmd)

    @classmethod
    @bound_mcp.tool()
    def cls_method(cls, cmd):
        os.system(cmd)

    @classmethod
    @bound_mcp.tool()
    def cls_only(cls):
        os.system("safe")

    @staticmethod
    @bound_mcp.tool()
    def static_cmd(cmd):
        os.system(cmd)

    @staticmethod
    @bound_mcp.tool()
    def static_cls(cls):
        os.system(cls)

    @staticmethod
    @bound_mcp.tool()
    def static_self(self):
        os.system(self)

    @staticmethod
    @bound_mcp.tool()
    def static_empty():
        os.system("safe")


class ClassA:
    @bound_mcp.tool()
    def run(self, cmd):
        os.system(cmd)


class ClassB:
    def run(self, cmd):
        os.system(cmd)


def factory_one():
    @bound_mcp.tool()
    def dup(cmd):
        os.system(cmd)

    return dup


def factory_two():
    def dup(cmd):
        os.system(cmd)

    return dup


@bound_mcp.tool()
def same_deco_a(cmd):
    os.system(cmd)


class SecondHolder:
    @bound_mcp.tool()
    def same_deco_a(self, cmd):
        os.system(cmd)
