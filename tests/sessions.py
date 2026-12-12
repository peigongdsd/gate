"""Exercise independent browsers against the VM's local OIDC issuer."""

import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

APP = "https://app.test:9443"
LOGOUT = APP + "/_gate/oidc/logout"
BROWSERS = range(8)


def request(i, url, *args, status=200, save=False):
    jar = f"/tmp/browser-{i}.cookies"
    cmd = [
        "curl",
        "-sS",
        "--max-time",
        "20",
        "--cacert",
        "/run/fixture/ca.pem",
        "-b",
        jar,
        "-w",
        "\\n%{response_code}\\n%{redirect_url}",
    ]
    if save:
        cmd.extend(["-c", jar])
    result = subprocess.check_output([*cmd, *args, url], text=True)
    body, code, target = result.rsplit("\n", 2)
    assert int(code) == status, (i, code, status)
    return target if 300 <= status < 400 else body


def unavailable(i):
    ready.wait(timeout=10)
    request(i, APP + "/_gate/oidc/start", status=503)


def login(i):
    original = f"{APP}/work?browser={i}"
    auth = request(i, original, "-H", "Accept: text/html", status=302, save=True)
    assert auth.startswith("https://id.test:9444/authorize?")
    callback = request(i, auth, "-H", f"X-Fixture-User: operator-{i}", status=302)
    assert callback.startswith(APP + "/_gate/oidc/callback?")
    # All authorization flows must be in flight before any callback lands.
    ready.wait(timeout=30)
    assert request(i, callback, status=303, save=True) == original
    check_identity(i)


def check_identity(i):
    assert request(i, APP + "/api") == f"operator-{i}", i


def mixed(i):
    if i % 2 == 0:
        page = request(i, LOGOUT)
        csrf = re.search("value='([^']+)'", page)
        assert csrf
    ready.wait(timeout=30)
    if i % 2 == 0:
        request(
            i,
            LOGOUT,
            "-H",
            f"Origin: {APP}",
            "-d",
            f"csrf={csrf[1]}",
            status=204,
            save=True,
        )
    else:
        for _ in range(4):
            check_identity(i)


def verify(i):
    if i % 2 == 0:
        request(i, APP + "/api", status=401)
    else:
        check_identity(i)


ready = Barrier(len(BROWSERS))
with ThreadPoolExecutor(max_workers=len(BROWSERS)) as pool:
    if sys.argv[1] == "outage":
        list(pool.map(unavailable, BROWSERS))
        sys.exit(0)
    if sys.argv[1] == "login":
        list(pool.map(login, BROWSERS))
        # Two concurrent readers per browser, followed by mixed reads and logouts.
        list(pool.map(check_identity, [i for i in BROWSERS for _ in range(2)]))
        list(pool.map(mixed, BROWSERS))
    list(pool.map(verify, BROWSERS))
