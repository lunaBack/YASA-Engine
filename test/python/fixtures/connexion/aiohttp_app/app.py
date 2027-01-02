import os
import connexion

app = connexion.AioHttpApp(__name__)
app.add_api('openapi.yaml')


async def aiohttp_handler(cmd):
    os.system(cmd)
    return {'ok': True}


async def aiohttp_query_params_neg():
    # AioHttpApp (Connexion 2.x) exposes neither v3 query_params nor active Flask request context
    os.system(connexion.request.query_params.get('cmd'))
    os.system(connexion.request.args.get('cmd'))
    os.system(connexion.request.get_json())
    os.system(connexion.request.get_data())
    return {'ok': True}
