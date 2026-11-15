import os
import pickle
import requests


def run(cmd):
    os.system(cmd)


def lookup(cur, uid):
    cur.execute(f"SELECT * FROM users WHERE id = {uid}")


def fetch(url):
    return requests.get(url, verify=False)


def load(blob):
    return pickle.loads(blob)
