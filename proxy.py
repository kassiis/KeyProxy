"""Start with python proxy.py under the dedicated Windows account."""
import hashlib
import hmac
import logging
import sqlite3
from contextlib import AsyncExitStack, closing

import httpx
import uvicorn
from fastapi import Depends, FastAPI, Request
from fastapi.responses import Response, StreamingResponse

from manage import config, state_dir, vault


def reserve(db, name, limit):
    # SQLite serializes the check and increment, including across processes.
    with closing(sqlite3.connect(db, isolation_level=None)) as conn:
        conn.execute("CREATE TABLE IF NOT EXISTS usage (name TEXT PRIMARY KEY, day TEXT, n INTEGER)")
        return conn.execute("""
            INSERT INTO usage VALUES (?, date('now'), 1)
            ON CONFLICT(name) DO UPDATE SET
                n = CASE WHEN day = excluded.day THEN n + 1 ELSE 1 END,
                day = excluded.day
            WHERE day <> excluded.day OR n < ?
        """, (name, limit)).rowcount == 1


async def redact(chunks, key):
    # Hold only a suffix that could complete a match in the next chunk.
    pending = b""
    async for chunk in chunks:
        data = pending + chunk
        parts = data.split(key)
        tail = parts.pop()
        size = min(len(key) - 1, len(tail))
        while size and not tail.endswith(key[:size]):
            size -= 1
        pending = tail[len(tail) - size:]
        safe = b"[REDACTED]".join(parts + [tail[:len(tail) - size]])
        if safe:
            yield safe
    if pending:
        yield pending


async def lifetime():
    async with AsyncExitStack() as stack:
        yield stack


def create_app(apis, store, folder, transport=None):
    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None, redirect_slashes=False)

    @app.middleware("http")
    async def guard(request, call_next):
        try:
            auth = request.headers.getlist("authorization")
            digest = (folder / "token.sha256").read_bytes()
            if (len(auth) != 1 or not auth[0].startswith("Bearer ") or
                    not hmac.compare_digest(hashlib.sha256(auth[0][7:].encode()).digest(), digest)):
                return Response(status_code=401)
            if request.scope["raw_path"] != request.url.path.encode() or "%" in request.url.path:
                return Response(status_code=400)
            return await call_next(request)
        except Exception:
            return Response(status_code=503)

    @app.get("/apis")
    async def discover():
        return [dict(name=name, function=a["function"], local_route=f"/use/{name}/{{path}}",
                     allowed_methods=a["allowed_methods"], allowed_paths=a["allowed_paths"])
                for name, a in apis.items()]

    @app.api_route("/use/{name}/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
    async def use(request: Request, name: str, path: str, stack=Depends(lifetime)):
        api = apis.get(name)
        if not api or path not in api["allowed_paths"] or request.method not in api["allowed_methods"]:
            return Response(status_code=403)
        key = store.get_password("KeyProxy/" + name, name)
        if not key:
            return Response(status_code=503)
        url = httpx.URL(api["base_url"] + "/" + path).copy_with(query=request.scope["query_string"] or None)
        headers = {"Accept-Encoding": "identity"}
        for field in ("accept", "content-type"):
            if field in request.headers:
                headers[field] = request.headers[field]
        headers[api["auth_header"]] = api["auth_format"].replace("{key}", key)
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > 16 * 1024 * 1024:
                return Response(status_code=413)
            body.extend(chunk)
        if not reserve(folder / "usage.sqlite", name, api["daily_limit"]):
            return Response(status_code=429)
        try:
            client = await stack.enter_async_context(httpx.AsyncClient(
                transport=transport, trust_env=False, follow_redirects=False, timeout=60))
            upstream = await stack.enter_async_context(
                client.stream(request.method, url, headers=headers, content=bytes(body)))
        except httpx.HTTPError:
            return Response(status_code=502)
        if upstream.is_redirect or upstream.headers.get("content-encoding", "identity") != "identity":
            return Response(status_code=502)
        mime = upstream.headers.get("content-type", "").split(";")[0].lower()
        if mime not in {"application/json", "text/event-stream", "text/plain", "application/x-ndjson"}:
            mime = "application/octet-stream"
        return StreamingResponse(redact(upstream.aiter_raw(), key.encode()),
                                 upstream.status_code, media_type=mime,
                                 headers={"Cache-Control": "no-store",
                                          "X-Content-Type-Options": "nosniff"})

    return app


if __name__ == "__main__":
    logging.disable(logging.CRITICAL)
    folder = state_dir()
    if not (folder / "token.sha256").exists():
        raise SystemExit("Run manage.py token first.")
    uvicorn.run(create_app(config(), vault(), folder), host="127.0.0.1", port=8000,
                access_log=False, log_config=None, proxy_headers=False, ws="none")
