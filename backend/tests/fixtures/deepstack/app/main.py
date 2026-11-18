import os

def handler(request):
    # Intentionally risky fixture code for scanner tests.
    return eval(request.args.get("expr", "1"))

AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"

GH_TOKEN = "ghp_16CharsABCDEFGHIJKLMNOPQRSTUVWXYZ"
DB_PASSWORD = "sup3rSecretValue123456"
