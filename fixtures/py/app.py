# Deliberately vulnerable samples for spar-action's own tests. Each line marked "expect:" must be found.
import os, pickle, subprocess, yaml, requests
from flask import Flask

app = Flask(__name__)

def handler(user_input, cur, blob):
    subprocess.run("ls " + user_input, shell=True)  # expect: spar.python.subprocess-shell-true
    subprocess.run("ls -la", shell=True)  # fine: fixed string
    eval(user_input)  # expect: spar.python.eval-exec
    cur.execute(f"SELECT * FROM users WHERE id = {user_input}")  # expect: spar.python.sql-string-building
    cur.execute("SELECT * FROM users WHERE id = %s", (user_input,))  # fine
    pickle.loads(blob)  # expect: spar.python.unsafe-deserialization
    yaml.load(blob, Loader=yaml.SafeLoader)  # fine
    requests.get("https://example.com", verify=False)  # expect: spar.python.tls-verification-disabled

app.run(debug=True)  # expect: spar.python.flask-debug
