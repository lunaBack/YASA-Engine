import connexion
from connexion.resolver import RestyResolver, MethodViewResolver

app = connexion.App(__name__)
app.add_api('items.yaml', resolver=RestyResolver('api', collection_endpoint_name='list_items'))
app.add_api('books.yaml', resolver=MethodViewResolver('views'))
