import tempfile


def scratch():
    # ruleid: python-tempfile-mktemp
    path = tempfile.mktemp()
    # ok: python-tempfile-mktemp
    handle, other = tempfile.mkstemp()
    return path, handle, other
