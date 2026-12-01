"""Clean secrets fixture: secrets come from the environment, never from code."""

import os

DEBUG = False
api_key = os.environ["API_KEY"]
