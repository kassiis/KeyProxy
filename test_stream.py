"""Exercise both sockets with an ephemeral test CA and no external network."""
import socket
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import Mock

import httpx
import trustme
import uvicorn

import manage
import proxy


def test_live_stream(tmp_path, capsys):
    release = threading.Event()

    class Fake(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"first\nfake-")
            if release.wait(5):
                self.wfile.write(b"secret\n")

    ca = trustme.CA()
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ca.issue_cert("127.0.0.1").configure_cert(tls)
    verify = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ca.configure_trust(verify)
    manage.main(["token"], folder=tmp_path)
    auth = {"Authorization": "Bearer " + capsys.readouterr().out.strip()}
    store = Mock()
    store.get_password.return_value = "fake-secret"
    with HTTPServer(("127.0.0.1", 0), Fake) as fake, socket.socket() as sock:
        fake.socket = tls.wrap_socket(fake.socket, server_side=True)
        apis = manage.config()
        apis["weather"]["base_url"] = f"https://127.0.0.1:{fake.server_port}"
        transport = httpx.AsyncHTTPTransport(verify=verify, trust_env=False)
        app = proxy.create_app(apis, store, tmp_path, transport)
        sock.bind(("127.0.0.1", 0))
        url = f"http://127.0.0.1:{sock.getsockname()[1]}/use/weather/forecast"
        server = uvicorn.Server(uvicorn.Config(app, log_config=None, access_log=False, ws="none"))
        worker = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        threading.Thread(target=fake.serve_forever, daemon=True).start()
        worker.start()
        try:
            for _ in range(200):
                if server.started:
                    break
                time.sleep(0.01)
            assert server.started
            with httpx.stream("GET", url, headers=auth, trust_env=False) as response:
                lines = response.iter_lines()
                assert next(lines) == "first"
                release.set()
                assert list(lines) == ["[REDACTED]"]
        finally:
            release.set()
            server.should_exit = True
            worker.join(5)
            fake.shutdown()
