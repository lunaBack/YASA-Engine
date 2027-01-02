import os
import subprocess
from connexion import request


class _Cursor:
    def execute(self, sql):
        return sql


cursor = _Cursor()


def get_user(user_id, token_info=None, user=None):
    cursor.execute("SELECT * FROM users WHERE id = '" + user_id + "'")
    if token_info:
        cursor.execute(token_info)
    if user:
        return user
    return {}


def search_users(q, x_custom_cmd=None, theme_file=None):
    os.system(q)
    # Connexion does NOT inject header/cookie kwargs; read via connexion.request
    if x_custom_cmd:
        os.system(x_custom_cmd)
    if theme_file:
        open(theme_file).read()
    hdr_cmd = request.headers.get('X-Custom-Cmd')
    subprocess.run(hdr_cmd)
    ck_file = request.cookies.get('theme_file')
    return open(ck_file).read()


def create_user(body):
    return eval(body['expr'])


def create_custom(custom_payload):
    return eval(custom_payload['code'])


def unreferenced_helper(cmd):
    os.system(cmd)
