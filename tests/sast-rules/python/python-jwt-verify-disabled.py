import jwt


def claims(token, key):
    # ruleid: python-jwt-verify-disabled
    jwt.decode(token, options={"verify_signature": False})
    # ruleid: python-jwt-verify-disabled
    jwt.decode(token, key, algorithms=["HS256"], options={"verify_exp": True, "verify_signature": False})
    # ok: python-jwt-verify-disabled
    jwt.decode(token, key, algorithms=["RS256"])
