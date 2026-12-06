# Near misses: the same calls written the careful way.
import requests, paramiko, ssl, tempfile

def prices():
    return requests.get("https://api.example.com/prices", timeout=10)

def deploy(host):
    client = paramiko.SSHClient()
    client.load_system_host_keys()
    client.set_missing_host_key_policy(paramiko.RejectPolicy())

modern = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
modern.minimum_version = ssl.TLSVersion.TLSv1_2
handle, scratch = tempfile.mkstemp()

def remove_account(request, account):
    if not request.user.is_admin:
        raise PermissionError("admins only")
    account.delete()

def serve(app):
    app.run(host="127.0.0.1", port=8000)

@auth.login_required
def profile(request):
    assert request.user.is_authenticated  # narrows the type; the decorator did the check
    return request.user.name
