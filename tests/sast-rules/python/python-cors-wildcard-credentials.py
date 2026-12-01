from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from flask import Flask
from flask_cors import CORS

app = FastAPI()
# ruleid: python-cors-wildcard-credentials
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)
# ok: python-cors-wildcard-credentials
app.add_middleware(CORSMiddleware, allow_origins=["https://app.example.test"], allow_credentials=True)
# ok: python-cors-wildcard-credentials
app.add_middleware(CORSMiddleware, allow_origins=["*"])

flask_app = Flask(__name__)
# ruleid: python-cors-wildcard-credentials
CORS(flask_app, origins="*", supports_credentials=True)
# ok: python-cors-wildcard-credentials
CORS(flask_app, origins=["https://app.example.test"], supports_credentials=True)
