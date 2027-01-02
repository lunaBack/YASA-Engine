import os


class App:
    def __init__(self, name):
        self.name = name

    def add_api(self, spec):
        pass


app = App(__name__)
app.add_api('openapi.yaml')


def fake_handler(cmd):
    os.system(cmd)
