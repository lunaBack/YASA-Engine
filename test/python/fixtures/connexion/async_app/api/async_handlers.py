import os
import subprocess
from connexion import request as cx_req


async def run_task():
    payload = await cx_req.json()
    os.system(payload['cmd'])
    cmd = cx_req.query_params.get('cmd')
    subprocess.check_output(cmd)
    return {'ok': True}


async def read_raw_body():
    raw = await cx_req.get_body()
    return open(raw).read()


def dead_helper():
    os.system(cx_req.query_params.get('cmd'))
