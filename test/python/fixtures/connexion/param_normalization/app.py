import os
import connexion

app = connexion.App(__name__)
app.add_api('sanitized.yaml', pythonic_params=False)
app.add_api('pythonic.yaml', pythonic_params=True)


def sanitized_handler(jobname, userid, name, filter_cmd, job_name=None):
    os.system(jobname)
    os.system(userid)
    os.system(name)
    os.system(filter_cmd)
    if job_name:
        os.system(job_name)


def pythonic_handler(id_, class_):
    os.system(id_)
    eval(class_)
