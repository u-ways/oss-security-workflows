import subprocess


def run(user_input):
    # ruleid: python-subprocess-shell-true
    subprocess.run(f"ls {user_input}", shell=True)
    # ruleid: python-subprocess-shell-true
    subprocess.check_output("grep " + user_input, shell=True)
    # ok: python-subprocess-shell-true
    subprocess.run("ls -la", shell=True)
    # ok: python-subprocess-shell-true
    subprocess.run(["ls", user_input])
