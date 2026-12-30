import json
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock

import httpx
import pytest
from fastapi.testclient import TestClient

import manage
import proxy

KEY = "fake-secret-123"


class Chunks(httpx.AsyncByteStream):
    async def __aiter__(self):
        for part in (b"ok fake-", b"sec", b"ret-123!", KEY.encode(), b"fa"):
            yield part


@pytest.fixture
def setup(tmp_path, capsys, monkeypatch):
    def forbidden():
        pytest.fail("Real vault access forbidden")
    monkeypatch.setattr(manage, "vault", forbidden)
    monkeypatch.setattr(proxy, "vault", forbidden)
    store = Mock()
    store.get_password.return_value = KEY
    manage.main(["token"], folder=tmp_path)
    token = capsys.readouterr().out.strip()
    calls = []

    async def upstream(request):
        calls.append(request)
        if request.url.query == b"redirect":
            return httpx.Response(307, headers={"location": "https://other.invalid/"})
        if request.url.query == b"error":
            raise httpx.ConnectError(KEY)
        return httpx.Response(200, stream=Chunks(), headers={"X-Leak": KEY, "Content-Type": "text/event-stream"})

    apis = manage.config()
    apis["weather"]["daily_limit"] = 1
    app = proxy.create_app(apis, store, tmp_path, httpx.MockTransport(upstream))
    with TestClient(app, headers={"Authorization": "Bearer " + token}) as client:
        yield client, calls, store


def test_management(monkeypatch, capsys):
    store = Mock()
    monkeypatch.setattr(manage.getpass, "getpass", lambda prompt: KEY)
    manage.main(["add", "writer"], store)
    store.set_password.assert_called_once_with("KeyProxy/writer", "writer", KEY)
    store.get_password.side_effect = [None, KEY]
    manage.main(["list"], store)
    manage.main(["remove", "writer"], store)
    store.delete_password.assert_called_once_with("KeyProxy/writer", "writer")
    assert capsys.readouterr().out == "writer\n"


def test_auth_and_discovery(setup, tmp_path, capsys):
    client, calls, _ = setup
    data = client.get("/apis").json()
    assert len(data) == 2
    assert all(set(a) == {"name", "function", "local_route", "allowed_methods", "allowed_paths"} for a in data)
    manage.main(["token"], folder=tmp_path)
    token = capsys.readouterr().out.strip()
    assert client.get("/apis").status_code == 401
    client.headers.clear()
    for path in ("/apis", "/docs", "/use/weather/forecast", "/"):
        assert client.get(path).status_code == 401
    assert client.get("/apis", headers={"Authorization": "Bearer " + token}).status_code == 200
    assert not calls


def test_forward(setup):
    client, calls, _ = setup
    response = client.post("/use/writer/v1/generate", json={"prompt": "Hi"},
                           headers={"X-API-Key": "bad", "Cookie": "a=b", "Proxy-Authorization": "bad"})
    assert response.content == b"ok [REDACTED]![REDACTED]fa"
    assert "x-leak" not in response.headers
    req, = calls
    assert str(req.url) == "https://writer.example.org/v1/generate"
    assert req.headers["Authorization"] == "Bearer " + KEY
    assert not {"cookie", "proxy-authorization", "x-api-key"}.intersection(req.headers)
    assert json.loads(req.content) == {"prompt": "Hi"}


def test_limit(setup, tmp_path):
    client, calls, _ = setup
    path = "/use/weather/forecast?city=Paris"
    assert client.get(path).status_code == 200
    assert client.get(path).status_code == 429
    req, = calls
    assert str(req.url) == "https://weather.example.com/v1/forecast?city=Paris"
    assert req.headers["X-API-Key"] == KEY and "authorization" not in req.headers
    with ThreadPoolExecutor(6) as pool:
        assert sum(pool.map(lambda _: proxy.reserve(tmp_path / "usage.sqlite", "other", 3), range(12))) == 3


def test_denials(setup):
    client, calls, store = setup
    for path in ("%2e%2e/forecast", "a%2fforecast", "%66orecast", "//evil", "x\\forecast", "%252e%252e", "other"):
        assert client.get("/use/weather/" + path).status_code in (400, 403, 404)
    assert client.post("/use/weather/forecast").status_code == 403
    assert not calls
    store.get_password.return_value = None
    assert client.get("/use/weather/forecast").status_code == 503


@pytest.mark.parametrize("query", ["redirect", "error"])
def test_upstream_failure(setup, query):
    client, calls, _ = setup
    r = client.get("/use/weather/forecast?" + query)
    assert r.status_code == 502 and not r.content and len(calls) == 1


@pytest.mark.parametrize("url", ["http://example.org", "https://host/..", "https://a@b", "https://host?x"])
def test_invalid_config(tmp_path, url):
    file = tmp_path / "apis.json"
    file.write_text(json.dumps([dict(manage.config()["writer"], base_url=url)]))
    with pytest.raises(ValueError):
        manage.config(file)


def test_argument_error_does_not_echo_key(capsys):
    with pytest.raises(SystemExit):
        manage.main(["add", "weather", KEY], Mock())
    captured = capsys.readouterr()
    assert KEY not in captured.err + captured.out


def test_oversized_upload(setup):
    client, calls, _ = setup
    assert client.post("/use/writer/v1/generate", content=b"x" * (16 * 1024**2 + 1)).status_code == 413
    assert not calls


def test_reserved_header(tmp_path):
    file = tmp_path / "apis.json"
    file.write_text(json.dumps([dict(manage.config()["writer"], auth_header="Host")]))
    with pytest.raises(ValueError):
        manage.config(file)


def test_duplicate_auth(setup):
    client, calls, _ = setup
    auth = ("Authorization", client.headers["authorization"])
    assert client.get("/apis", headers=[auth, auth]).status_code == 401
    assert not calls
