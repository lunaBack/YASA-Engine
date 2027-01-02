import subprocess


def run_job(job_cmd):
    # Decoy module outside root_path='api.handlers'; must NOT be matched
    subprocess.run(job_cmd)
