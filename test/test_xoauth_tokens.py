import json
import os
import signal
import socket
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

SCRIPT = os.path.join(os.path.dirname(__file__), os.pardir,
                      'getmail-gmail-xoauth-tokens')
PASTE_PROMPT = 'paste it here'


class TokenServer(HTTPServer):
    """Stands in for the token endpoint of the mail provider."""

    def __init__(self):
        super().__init__(('127.0.0.1', 0), TokenHandler)
        self.requests = []
        self.accept = True


class TokenHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers['Content-Length'])
        self.server.requests.append(self.rfile.read(length).decode())
        if self.server.accept:
            status = 200
            body = {'access_token': 'ACCESS', 'refresh_token': 'REFRESH',
                    'expires_in': 3600}
        else:
            status, body = 400, {'error': 'invalid_client'}
        self.send_response(status)
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())

    def log_message(self, format, *args):
        pass


@pytest.fixture
def server():
    server = TokenServer()
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    yield server
    server.shutdown()
    thread.join()
    server.server_close()


@pytest.fixture
def tokenfile(tmp_path, server):
    url = 'http://127.0.0.1:%d/' % server.server_port
    path = tmp_path / 'token.json'
    path.write_text(json.dumps({
        'user': 'user', 'scope': 'scope', 'client_id': 'id',
        'client_secret': 'secret', 'auth_uri': url + 'auth',
        'token_uri': url + 'token'}))
    return path


class Init:
    """A running "getmail-gmail-xoauth-tokens --init"."""

    def __init__(self, tokenfile):
        with socket.socket() as sock:
            sock.bind(('localhost', 0))
            self.port = sock.getsockname()[1]
        self.process = subprocess.Popen(
            [sys.executable, SCRIPT, '--init', '--port', str(self.port),
             str(tokenfile)],
            env=dict(os.environ, no_proxy='*'), text=True,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE)
        for line in self.process.stdout:
            if 'press Ctrl+C' in line:
                break

    def browse(self, path):
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        url = 'http://localhost:%d/%s' % (self.port, path)
        with opener.open(url, timeout=10) as response:
            return response.read().decode()

    def finish(self, stdin=''):
        try:
            return self.process.communicate(stdin, timeout=20)
        finally:
            self.process.kill()


@pytest.fixture
def init(tokenfile):
    init = Init(tokenfile)
    yield init
    init.process.kill()
    init.process.communicate()


def test_success(init, server, tokenfile):
    assert 'code received' in init.browse('?code=CODE')
    stdout, stderr = init.finish()
    assert init.process.returncode == 0
    assert 'Success' in stdout
    assert PASTE_PROMPT not in stdout
    assert stderr == ''
    assert 'code=CODE' in server.requests[0]
    assert json.loads(tokenfile.read_text())['refresh_token'] == 'REFRESH'


def test_rejected_by_token_server(init, server, tokenfile):
    server.accept = False
    before = tokenfile.read_text()
    init.browse('?code=CODE')
    stdout, stderr = init.finish()
    assert init.process.returncode == 1
    assert 'invalid_client' in stderr
    assert 'Traceback' not in stderr
    assert PASTE_PROMPT not in stdout
    assert tokenfile.read_text() == before


def test_access_declined(init, server):
    assert 'not granted' in init.browse('?error=access_denied')
    stdout, stderr = init.finish()
    assert init.process.returncode == 1
    assert 'access_denied' in stderr
    assert PASTE_PROMPT not in stdout
    assert server.requests == []


def test_unrelated_request_is_ignored(init):
    with pytest.raises(urllib.error.HTTPError):
        init.browse('favicon.ico')
    init.browse('?code=CODE')
    init.finish()
    assert init.process.returncode == 0


@pytest.mark.parametrize(('address', 'returncode'), [
    ('http://localhost/?code=PASTED', 0),
    ('http://localhost/?approvalCode=PASTED', 0),
    ('http://localhost/?error=access_denied', 1),
    ('nonsense', 1),
])
def test_ctrl_c_asks_for_address(init, server, address, returncode):
    init.process.send_signal(signal.SIGINT)
    stdout, stderr = init.finish(address + '\n')
    assert PASTE_PROMPT in stdout
    assert 'Traceback' not in stderr
    assert init.process.returncode == returncode
    assert len(server.requests) == (returncode == 0)


def test_token_server_unreachable(tokenfile):
    data = json.loads(tokenfile.read_text())
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        data['token_uri'] = 'http://127.0.0.1:%d/' % sock.getsockname()[1]
    tokenfile.write_text(json.dumps(data))
    second = Init(tokenfile)
    second.browse('?code=CODE')
    _, stderr = second.finish()
    assert second.process.returncode == 1
    assert 'could not reach' in stderr
    assert 'Traceback' not in stderr


def test_normal_call_prints_only_the_token(tokenfile):
    # getmail uses the output as password
    data = json.loads(tokenfile.read_text())
    data.update(refresh_token='REFRESH', expires_at=0)
    tokenfile.write_text(json.dumps(data))
    result = subprocess.run(
        [sys.executable, SCRIPT, str(tokenfile)], text=True,
        env=dict(os.environ, no_proxy='*'), capture_output=True, timeout=20,
        check=False)
    assert (result.returncode, result.stdout, result.stderr) == (0, 'ACCESS\n', '')
