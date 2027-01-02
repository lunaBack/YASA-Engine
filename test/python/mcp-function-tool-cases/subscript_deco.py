import os


class Registry:
    def __getitem__(self, key):
        return lambda fn: fn


class ServerHolder:
    def tool(self, fn):
        return fn


class App:
    def __getitem__(self, key):
        return ServerHolder()


registry = Registry()
app = App()
tool = "tool"
server = "server"


@registry[tool]
def subscript_bare_decoy(cmd):
    os.system(cmd)


@app[server].tool
def subscript_chain_decoy(cmd):
    os.system(cmd)


@registry["tool"]
def subscript_literal_decoy(cmd):
    os.system(cmd)
