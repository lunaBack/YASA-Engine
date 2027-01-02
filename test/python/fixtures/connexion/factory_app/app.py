import os
import connexion


def create_app():
    app = connexion.FlaskApp(__name__)
    app.add_api('openapi.yaml')
    return app


def uncalled_factory():
    unused = connexion.FlaskApp(__name__)
    unused.add_api('unused.yaml')
    return unused


def factory_eval(expr):
    return eval(expr)


def unused_eval(expr):
    return eval(expr)


application = create_app()
