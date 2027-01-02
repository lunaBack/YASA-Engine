import os
from connexion import App, request

app = App(__name__)
app.add_api('openapi.yaml')


def local_reimport_handler():
    from connexion import request as local_req
    os.system(local_req.args.get('cmd'))


def alias_then_shadow():
    from connexion import request
    r = request
    request = SafeReq()
    os.system(r.args.get('cmd'))
    os.system(request.args.get('safe'))


def shadow_then_reimport():
    request = SafeReq()
    os.system(request.args.get('cmd'))
    from connexion import request
    os.system(request.args.get('cmd'))


def branch_alias_merge(cond=True):
    if cond:
        r = request
    else:
        r = request
    os.system(r.args.get('cmd'))


class SafeReq:
    args = {'cmd': 'safe', 'safe': 'safe'}
