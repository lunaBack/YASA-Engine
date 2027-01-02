import os
import connexion

app = connexion.App(__name__)
app.add_api(
    {
        'openapi': '3.0.0',
        'info': {'title': 'Inline Spec', 'version': '1.0'},
        'paths': {
            '/inline': {
                'get': {
                    'operationId': 'app.inline_cmd',
                    'parameters': [
                        {'name': 'jobName', 'in': 'query', 'schema': {'type': 'string'}}
                    ],
                    'responses': {'200': {'description': 'OK'}},
                }
            }
        },
    },
    pythonic_params=True,
)


def inline_cmd(job_name):
    os.system(job_name)
