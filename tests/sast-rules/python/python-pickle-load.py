import json
import pickle


def load(blob, handle):
    # ruleid: python-pickle-load
    pickle.loads(blob)
    # ruleid: python-pickle-load
    pickle.load(handle)
    # ok: python-pickle-load
    json.loads(blob)
