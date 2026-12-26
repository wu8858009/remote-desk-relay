"""遠端連線桌面 — 中繼伺服器。只需要 websockets 套件。

環境變數：RELAY_KEY（必填，兩台電腦設定裡要填一樣的金鑰）、PORT（預設 8080）
只把兩端的加密資料互相轉送；沒有密碼、看不到畫面，也不儲存任何內容。
"""
import asyncio
import hashlib
import hmac
import json
import os
import secrets
import sys
import time
import urllib.parse
from http import HTTPStatus

from websockets.asyncio.server import serve
from websockets.datastructures import Headers
from websockets.exceptions import ConnectionClosed
from websockets.http11 import Response

KEY = os.environ.get("RELAY_KEY", "")
HERE = os.path.dirname(os.path.abspath(__file__))
hosts = {}          # 代碼 → (secret 雜湊, 控制連線)
claims = {}         # 代碼 → (secret 雜湊, 最後看到的時間)，避免別人冒用代碼
waiting = {}        # sid → Future(被控端資料連線)
fails = {}          # ip → [次數, 時間]


def client_ip(ws, req=None):
    fwd = (req or ws.request).headers.get("X-Forwarded-For", "")
    return (fwd.split(",")[0].strip() or str(ws.remote_address[0]))[:45]


async def pipe(a, b):
    async def one(src, dst):
        try:
            async for m in src:
                if isinstance(m, bytes):
                    await dst.send(m)
        except ConnectionClosed:
            pass
    ts = [asyncio.create_task(one(a, b)), asyncio.create_task(one(b, a))]
    await asyncio.wait(ts, return_when=asyncio.FIRST_COMPLETED)
    await asyncio.gather(a.close(), b.close(), return_exceptions=True)
    for t in ts:
        t.cancel()


async def handler(ws):
    ip = client_ip(ws)

    async def no(msg):
        await ws.send(json.dumps({"error": msg}))
        await ws.close()
    try:
        m = json.loads(await asyncio.wait_for(ws.recv(), 15))
        f = fails.get(ip)
        if f and f[0] >= 10 and time.time() - f[1] < 600:
            return await no("金鑰錯誤次數太多，請 10 分鐘後再試")
        if not hmac.compare_digest(str(m.get("key", "")).encode(), KEY.encode()):
            fails[ip] = [(f[0] if f and time.time() - f[1] < 600 else 0) + 1, time.time()]
            return await no("中繼伺服器金鑰不正確")
        role = m.get("role")
        if role == "host":
            code, h = str(m["code"])[:9], hashlib.sha256(str(m["secret"]).encode()).hexdigest()
            c = claims.get(code)
            if c and c[0] != h and time.time() - c[1] < 30 * 86400:
                return await no("這個代碼已被另一台電腦使用")
            old = hosts.get(code)
            claims[code] = (h, time.time())
            hosts[code] = (h, ws)
            if old:
                await old[1].close()
            await ws.send('{"ok":true}')
            try:
                await ws.wait_closed()
            finally:
                if hosts.get(code, (0, 0))[1] is ws:
                    del hosts[code]
                claims[code] = (h, time.time())
        elif role == "join":
            t = hosts.get(str(m.get("code")))
            if not t:
                return await no("對方目前不在線上（或沒有設定同一個中繼伺服器）")
            sid = secrets.token_urlsafe(18)
            fut = waiting[sid] = asyncio.get_running_loop().create_future()
            try:
                await t[1].send(json.dumps({"open": sid, "ip": ip}))
                other, done = await asyncio.wait_for(fut, 30)
            except (asyncio.TimeoutError, ConnectionClosed):
                return await no("對方沒有回應，請稍後再試")
            finally:
                waiting.pop(sid, None)
            await ws.send('{"ok":true}')
            await pipe(ws, other)
            done.set()
        elif role == "accept":
            fut = waiting.pop(str(m.get("sid")), None)
            if not fut or fut.done():
                return await no("連線已逾時")
            await ws.send('{"ok":true}')
            done = asyncio.Event()
            fut.set_result((ws, done))
            await done.wait()
        elif role == "query":
            codes = [str(c) for c in m.get("codes", [])][:200]
            await ws.send(json.dumps({"ok": True, "online": [c for c in codes if c in hosts]}))
            await ws.close()
        else:
            await no("不支援的要求")
    except (ConnectionClosed, ValueError, KeyError, TypeError, AttributeError, asyncio.TimeoutError):
        pass


FILES = {"/": ("web.html", "text/html; charset=utf-8"), "/icon.png": ("icon.png", "image/png"),
         "/app.webmanifest": ("app.webmanifest", "application/manifest+json"), "/sw.js": ("sw.js", "text/javascript; charset=utf-8")}


def web_ver(html):
    """網頁內容的指紋；網頁拿自己的和 /ver 比對，不同就自動更新。"""
    return hashlib.sha256(html).hexdigest()[:12].encode()


def keep(conn, req):
    """手機忘記金鑰時的備份：金鑰驗證過就發一個只有伺服器讀得到的 Cookie，之後憑它取回。
    瀏覽器會定期清掉網頁自己存的資料，但不會清這種 Cookie；換 RELAY_KEY 後舊 Cookie 自動失效。"""
    tok = hmac.new(KEY.encode(), b"rdesk-keep-v1", hashlib.sha256).hexdigest()
    give, ip = urllib.parse.unquote(req.headers.get("X-Keep", "")), client_ip(conn, req)
    jar = [c.strip() for c in req.headers.get("Cookie", "").split(";")]
    f = fails.get(ip)
    out = {"Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store"}
    body = b""
    if f and f[0] >= 10 and time.time() - f[1] < 600:
        pass
    elif give == "get":
        if any(hmac.compare_digest(c.encode(), b"rk=" + tok.encode()) for c in jar):
            body = KEY.encode()
    elif give and hmac.compare_digest(give.encode(), KEY.encode()):
        https = req.headers.get("X-Forwarded-Proto", "").split(",")[0].strip() == "https"
        out["Set-Cookie"] = f"rk={tok}; Path=/; Max-Age=34560000; HttpOnly; SameSite=Strict" + ("; Secure" if https else "")
        body = b"ok"
    elif give:
        fails[ip] = [(f[0] if f and time.time() - f[1] < 600 else 0) + 1, time.time()]
    out["Content-Length"] = str(len(body))
    return Response(HTTPStatus.OK, "OK", Headers(out), body)


def page(conn, req):
    if req.path.split("?")[0] == "/ws":
        return None
    if req.path.split("?")[0] == "/keep":
        return keep(conn, req)
    if req.path.split("?")[0] == "/health":
        body, kind = b"ok", "text/plain"
    elif req.path.split("?")[0] == "/ver":
        with open(os.path.join(HERE, "web.html"), "rb") as f:
            body, kind = web_ver(f.read()), "text/plain"
    elif req.path.split("?")[0] in FILES:
        name, kind = FILES[req.path.split("?")[0]]
        with open(os.path.join(HERE, name), "rb") as f:
            body = f.read()
        if name == "web.html":
            body = body.replace(b'/*VER*/""', b'"' + web_ver(body) + b'"', 1)
    else:
        return Response(HTTPStatus.NOT_FOUND, "Not Found", Headers({"Content-Length": "0"}), b"")
    return Response(HTTPStatus.OK, "OK", Headers({
        "Content-Type": kind, "Content-Length": str(len(body)), "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY"}), body)


async def main():
    if len(KEY) < 12:
        sys.exit("請設定環境變數 RELAY_KEY（至少 12 個字）")
    port = int(os.environ.get("PORT", "8080"))
    async with serve(handler, os.environ.get("BIND", "0.0.0.0"), port, process_request=page,
                     compression=None, max_size=64 * 1024 * 1024, max_queue=8,
                     ping_interval=25, ping_timeout=40) as s:
        print("中繼伺服器已啟動，連接埠", port, flush=True)
        await s.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
