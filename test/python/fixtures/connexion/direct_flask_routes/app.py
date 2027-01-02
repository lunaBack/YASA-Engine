import os
from connexion import FlaskApp

app = FlaskApp(__name__)
flask_app = app.app


def get_file(filename):
    return open(filename).read()


app.add_url_rule('/files/<filename>', 'get_file', view_func=get_file)


@flask_app.route('/exec/<cmd>')
def exec_cmd(cmd):
    os.system(cmd)
