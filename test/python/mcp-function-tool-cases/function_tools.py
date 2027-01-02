import os


def function_tool(*args, **kwargs):
    if len(args) == 1 and callable(args[0]) and not kwargs:
        return args[0]
    return lambda fn: fn


def tool(*args, **kwargs):
    if len(args) == 1 and callable(args[0]) and not kwargs:
        return args[0]
    return lambda fn: fn


class ToolsNamespace:
    @staticmethod
    def function_tool(*args, **kwargs):
        if len(args) == 1 and callable(args[0]) and not kwargs:
            return args[0]
        return lambda fn: fn

    @staticmethod
    def tool(*args, **kwargs):
        if len(args) == 1 and callable(args[0]) and not kwargs:
            return args[0]
        return lambda fn: fn

    @staticmethod
    def helper(fn):
        return fn


class AgentsNamespace:
    tools = ToolsNamespace()


class SelfContainer:
    mcp = ToolsNamespace()


class ToolApplication:
    def tool(self, *args, **kwargs):
        if len(args) == 1 and callable(args[0]) and not kwargs:
            return args[0]
        return lambda fn: fn


agents = AgentsNamespace()
other = AgentsNamespace()
self = SelfContainer()
app = ToolApplication()


@function_tool(name_override="renamed_tool")
def ft_override(cmd):
    os.system(cmd)


@agents.tools.function_tool()
def ft_chained(cmd):
    os.system(cmd)


@self.mcp.tool
def ft_self_mcp(cmd):
    os.system(cmd)


@function_tool
@tool
def ft_dup(cmd):
    os.system(cmd)


def build_agent():
    @function_tool
    def nested_ft(cmd):
        os.system(cmd)

    return nested_ft


build_agent()


class AgentTools:
    @function_tool
    def method_ft(self, cmd):
        os.system(cmd)


@app.tool()
def app_tool_default(cmd):
    os.system(cmd)


@app.tool
def app_tool_bare(cmd):
    os.system(cmd)


@other.tools.tool
def decoy_chained_leaf(cmd):
    os.system(cmd)


@other.tools.helper
def decoy_helper(cmd):
    os.system(cmd)
