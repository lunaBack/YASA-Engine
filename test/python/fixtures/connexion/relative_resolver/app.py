import connexion
from connexion.resolver import RelativeResolver

app = connexion.FlaskApp(__name__)
resolver = RelativeResolver(root_path='api.handlers')
app.add_api('openapi.yaml', resolver=resolver)
