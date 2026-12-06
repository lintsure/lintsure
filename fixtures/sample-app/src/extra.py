# Planted: network and file habits that are easy to leave in a script.
import requests, paramiko, ssl, tempfile, telnetlib

def prices():
    return requests.get("https://api.example.com/prices")

def deploy(host):
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

legacy = ssl.SSLContext(ssl.PROTOCOL_TLSv1)
scratch = tempfile.mktemp()
console = telnetlib.Telnet("10.0.0.5")

def remove_account(request, account):
    assert request.user.is_admin
    account.delete()

def serve(app):
    app.run(host="0.0.0.0", port=8000)
    total = 1  # lintsure-ignore
