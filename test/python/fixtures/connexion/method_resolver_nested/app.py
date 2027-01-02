import connexion
from connexion.resolver import MethodResolver, MethodViewResolver

app = connexion.FlaskApp(__name__)
app.add_api('method_view.yaml', resolver=MethodViewResolver('views'))
app.add_api('method.yaml', resolver=MethodResolver('mviews', collection_endpoint_name='list_all'))
