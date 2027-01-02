import os
import connexion

app = connexion.App(__name__)
app.add_api('openapi.yaml')


def shadowed_pkg_handler(cmd):
    os.system(cmd)
