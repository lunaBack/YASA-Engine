from connexion import FlaskApp

app = FlaskApp(__name__)
app.add_api('swagger.json', base_path='/v1')
