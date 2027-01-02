import os
from connexion import App, request

app = App(__name__)
app.add_api('openapi.yaml')


def shadowed_param_request(request):
    os.system(request.args.get('cmd'))


def reassigned_request():
    safe = 'echo ok'
    cmd: str
    a = cmd = safe
    os.system(cmd)
    request = SafeReq()
    os.system(request.args.get('cmd'))
    return a


class SafeReq:
    args = {'cmd': 'safe'}


def unreferenced_req_reader():
    os.system(request.args.get('cmd'))


def constant_only(cmd):
    cmd = 'ls'
    os.system(cmd)
