#!/usr/bin/env python3
"""Run <root>/app/server.py unmodified, with every outbound HTTP call sent to the fake GitHub.

usage: AU1_DATA_DIR=<tmp> AU1_FAKE_GITHUB=<url> PORT=<port> serve.py <root>

Redirecting here rather than through a setting in the app lets one test file run against both an
old and a new checkout. Any other non-loopback host is refused, so no test can reach the network.
"""
import os
import runpy
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

root = Path(sys.argv[1]).resolve()
data_dir = Path(os.environ["AU1_DATA_DIR"]).resolve()
if Path(tempfile.gettempdir()).resolve() not in data_dir.parents:
    sys.exit(f"refusing to run tests against non-temporary data dir {data_dir}")

FAKE = os.environ["AU1_FAKE_GITHUB"]
real_open = urllib.request.OpenerDirector.open


def guarded_open(self, fullurl, data=None, timeout=30):
    req = fullurl if isinstance(fullurl, urllib.request.Request) else urllib.request.Request(fullurl, data)
    url = urllib.parse.urlparse(req.full_url)
    if url.hostname in ("api.github.com", "github.com"):
        req.full_url = FAKE + url.path + (f"?{url.query}" if url.query else "")
    elif url.hostname not in ("127.0.0.1", "localhost"):
        raise urllib.error.URLError(f"blocked by tests: {url.hostname}")
    return real_open(self, req, data, timeout)


urllib.request.OpenerDirector.open = guarded_open
sys.path.insert(0, str(root / "app"))
sys.argv = [str(root / "app" / "server.py"), "--headless"]
runpy.run_path(sys.argv[0], run_name="__main__")
