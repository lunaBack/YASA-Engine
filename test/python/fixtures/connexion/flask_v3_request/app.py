import os
import connexion

app = connexion.FlaskApp(__name__)
app.add_api('openapi.yaml')


def flask_v3_query():
    # Connexion 3.1 FlaskApp can read connexion.request.query_params
    cmd = connexion.request.query_params.get('cmd')
    os.system(cmd)
