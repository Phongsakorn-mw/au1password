#!/usr/bin/env python3
"""How much the server asks of a database that is far away and that sleeps when nobody asks it anything.

usage: AU1_TEST_PG=<admin url> test_database_use.py [--root <checkout>]
The hosted server has its PostgreSQL on another continent, so every round trip counts.
"""
import argparse
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "support"))
from client import Device, Server, eventually, item, request, run_checks
from database_proxy import DatabaseProxy
from fake_github import FakeGitHub

ap = argparse.ArgumentParser()
ap.add_argument("--root", default=str(Path(__file__).resolve().parents[1]))
ROOT = ap.parse_args().root
HOST = "au1password.onrender.com"


def hosted(delay=0.0, **env):
    gh, proxy = FakeGitHub(), DatabaseProxy()
    srv = Server(ROOT, gh.url, env=env, database_proxy=proxy, public_host=HOST)
    proxy.delay = delay
    return srv, proxy, gh


def settled(proxy):
    """Wait until what the server does by itself after a start or a save is over."""
    def quiet():
        proxy.reset()
        time.sleep(1.5)
        return proxy.quiet()
    return eventually(quiet, timeout=6)


def timed(call):
    start = time.monotonic()
    status, _ = call()
    assert status == 200, status
    return time.monotonic() - start


def pages_need_no_database():
    srv, proxy, _ = hosted()
    time.sleep(1.5)
    for path in ("/", "/assets/sync-center.js", "/assets/quick-unlock.js", "/assets/vault-merge.js", "/favicon.svg", "/no-such-page"):
        proxy.reset()
        status, _ = request(srv.url, "GET", path, headers=srv.headers)
        assert status in (200, 404) and proxy.quiet(), f"GET {path} ({status}) used {proxy.used()}"


def status_needs_no_database():
    srv, proxy, _ = hosted()
    Device(srv, "alice").register()
    visitor = Device(srv, "visitor")
    time.sleep(1.5)
    assert visitor.call("GET", "/api/vault/status")[1]["mode"] == "multi_user"
    proxy.reset()
    for _ in range(3):
        assert visitor.call("GET", "/api/vault/status")[1]["user_count"] == 1
    assert proxy.quiet(), f"three status calls used {proxy.used()}"
    Device(srv, "bob").register()
    assert visitor.call("GET", "/api/vault/status")[1]["user_count"] == 2, "a new account is not counted"


def connections_are_used_again():
    srv, proxy, _ = hosted()
    alice = Device(srv, "alice").register([item("a1", "One")])
    alice.login()
    time.sleep(1.5)
    proxy.reset()
    alice.login()
    alice.save([item("a1", "Two")])
    assert alice.titles() == ["Two"]
    assert not proxy.opened, f"signing in and saving used {proxy.used()}"


def requests_do_not_queue():
    srv, proxy, _ = hosted()
    alice = Device(srv, "alice").register([item("a1", "One")])
    proxy.delay = 0.05
    load = lambda: alice.call("GET", "/api/vault/blob")
    with ThreadPoolExecutor(6) as pool:
        list(pool.map(lambda _: timed(load), range(6)))
        alone = min(timed(load) for _ in range(3))
        together = max(pool.map(lambda _: timed(load), range(6)))
    assert together < 2 * alone + 0.1, f"one request takes {alone:.2f} s, six at once take {together:.2f} s"


def database_can_sleep():
    srv, proxy, gh = hosted(AU1_SYNC_INTERVAL_SECONDS="1")
    for name, mode in (("alice", "auto"), ("bob", "periodic")):
        dev = Device(srv, name).register([item("a1", "One")])
        dev.connect(gh.add_user(name))
        dev.settings(sync_mode=mode)
        assert eventually(lambda: dev.status()["state"] == "synced"), f"{name}: {dev.status()['state']}"
    settled(proxy)
    proxy.reset()
    time.sleep(5)
    assert proxy.quiet(), f"nobody used the server for 5 seconds, and it used {proxy.used()}"


def sleeping_database_signs_nobody_out():
    srv, proxy, _ = hosted()
    alice = Device(srv, "alice").register([item("a1", "One")])
    for round_ in range(3):
        with ThreadPoolExecutor(4) as pool:
            assert [r[0] for r in pool.map(lambda _: alice.call("GET", "/api/vault/blob"), range(4))] == [200] * 4
        proxy.close_all()
        time.sleep(0.2)
        alice.save([item("a1", f"Saved after sleep {round_}")])
        proxy.close_all()
        time.sleep(0.2)
        alice.login()
        assert alice.titles() == [f"Saved after sleep {round_}"]


def settings_survive_a_failing_database():
    """The server uses its defaults while the database is away. Those must not be kept once it is back."""
    srv, proxy, _ = hosted()
    owner = Device(srv, "owner")
    owner.token = owner.call("POST", "/api/vault/init", {"password": "owner password"})[1]["token"]
    assert owner.call("POST", "/api/config", {"appearance": {"theme": "chosen"}})[0] == 200
    theme = lambda: owner.call("GET", "/api/config")[1]["appearance"]["theme"]
    assert theme() == "chosen", "a saved setting is not used by the next request"
    (srv.data_dir / "config.json").unlink()
    srv.restart()
    proxy.away = True
    proxy.close_all()
    assert owner.call("POST", "/api/vault/unlock", {"password": "not it"})[0] != 200
    proxy.away = False
    owner.token = owner.call("POST", "/api/vault/unlock", {"password": "owner password"})[1]["token"]
    assert theme() == "chosen", f"the server kept {theme()!r} from the time without its database"
    assert owner.call("POST", "/api/config", {"appearance": {"compact_mode": True}})[0] == 200
    assert "chosen" in srv.query("SELECT value_json FROM app_config")[0][0], "the defaults were stored over the settings"


def main():
    if not os.environ.get("AU1_TEST_PG"):
        sys.exit("AU1_TEST_PG=<admin url of a throwaway PostgreSQL> is required")
    return run_checks("Database use", [
        ("pages and files are served without the database", pages_need_no_database),
        ("the status call does not count accounts again", status_needs_no_database),
        ("signing in and saving open no new connection", connections_are_used_again),
        ("requests at the same time do not wait for each other", requests_do_not_queue),
        ("a server nobody uses leaves the database alone", database_can_sleep),
        ("a database that went to sleep signs nobody out and loses nothing", sleeping_database_signs_nobody_out),
        ("settings read while the database was away are not kept", settings_survive_a_failing_database),
    ])


if __name__ == "__main__":
    sys.exit(main())
