import os


def run(name):
    # ruleid: python-os-system-dynamic
    os.system("rm -rf /tmp/" + name)
    # ruleid: python-os-system-dynamic
    os.popen(f"cat {name}")
    # ok: python-os-system-dynamic
    os.system("uptime")
