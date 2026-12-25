#!/usr/bin/env python3
"""GitHub sync: account isolation, triggers, conflicts, large files, bad files, status.

usage: test_sync_github.py [--root <checkout>]
Runs real servers with temporary data directories against tests/support/fake_github.py.
"""
import argparse
import base64
import json
import os
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "support"))
from client import Device, Server, decrypt, eventually, item, request, run_checks, seal, unb64
from fake_github import FakeGitHub

ap = argparse.ArgumentParser()
ap.add_argument("--root", default=str(Path(__file__).resolve().parents[1]))
ROOT = ap.parse_args().root

gh = ALICE_GH = BOB_GH = None


def fresh_github():
    global gh, ALICE_GH, BOB_GH
    gh = FakeGitHub()
    ALICE_GH, BOB_GH = gh.add_user("alice"), gh.add_user("bob")


def server(**kw):
    return Server(ROOT, gh.url, **kw)


def remote_json(repo, path="vault.enc"):
    raw = gh.read(repo, path)
    assert raw is not None, f"nothing at {repo}/{path}"
    return json.loads(raw)


def connected_device(srv, name, token, items, mode="manual", policy="prompt"):
    dev = Device(srv, name).register(items)
    dev.connect(token)
    dev.settings(sync_mode=mode, conflict_policy=policy)
    return dev


def s1_status_is_private():
    fresh_github()
    srv = server()
    alice = connected_device(srv, "alice", ALICE_GH, [item("a1", "Alice bank")])
    bob = Device(srv, "bob").register([item("b1", "Bob mail")])
    seen = json.dumps([bob.status(), bob.call("GET", "/api/sync/providers")[1], bob.call("GET", "/api/config")[1]])
    assert "alice/vault" not in seen, "bob can read the name of alice's repository"
    assert bob.status()["providers"]["github"]["connected"] is False, "bob is shown as connected without connecting"
    assert alice.status()["providers"]["github"]["connected"] is True, "alice lost her own connection"
    assert ALICE_GH not in json.dumps([alice.status(), alice.call("GET", "/api/config")[1]]), "token returned by the API"


def s1_push_and_pull_do_not_cross():
    fresh_github()
    srv = server()
    alice = connected_device(srv, "alice", ALICE_GH, [item("a1", "Alice bank")])
    bob = Device(srv, "bob").register([item("b1", "Bob mail")])
    assert alice.push()[0] == 200
    before = gh.read("alice/vault")
    st, _ = bob.push()
    assert gh.read("alice/vault") == before, "bob's push replaced the file in alice's repository"
    assert st == 400, f"push without a connection returned {st}"
    st, _ = alice.pull()
    assert alice.titles() == ["Alice bank"], "alice's vault changed after pull"
    bob.connect(BOB_GH)
    assert bob.push()[0] == 200
    assert gh.read("bob/vault") is not None and gh.read("alice/vault") == before


def s1_no_borrowed_token():
    fresh_github()
    srv = server()
    connected_device(srv, "alice", ALICE_GH, [])
    bob = Device(srv, "bob").register([])
    gh.log.clear()
    for method, path, body in [
        ("POST", "/api/sync/test", {"provider": "github"}),
        ("POST", "/api/sync/test", {"provider": "github", "token": "••••••••"}),
        ("POST", "/api/sync/github/create-repo", {"token": "", "repo_name": "stolen"}),
        ("POST", "/api/sync/push", {}),
        ("POST", "/api/sync/pull", {}),
        ("POST", "/api/orgs", {"name": "Bob org", "wrapped_org_key": {"ct": "x", "epk": "y"}}),
    ]:
        bob.call(method, path, body)
    used = [e for e in gh.log if e["login"] == "alice"]
    assert not used, f"bob's requests reached GitHub as alice: {used}"


def s1_settings_do_not_cross():
    fresh_github()
    srv = server()
    alice = connected_device(srv, "alice", ALICE_GH, [item("a1", "Alice bank")], mode="manual", policy="local")
    bob = Device(srv, "bob").register([])
    bob.settings(sync_mode="periodic", conflict_policy="cloud")
    bob.call("POST", "/api/sync/config", {"provider": "github", "config": {"repo": "bob/vault", "token": BOB_GH}})
    bob.call("POST", "/api/config", {"sync": {"github": {"repo": "bob/vault"}, "sync_mode": "auto"}})
    bob.call("POST", "/api/sync/provider/select", {"provider": "gdrive"})
    st = alice.status()
    assert (st["sync_mode"], st["conflict_policy"]) == ("manual", "local"), f"bob changed alice's settings: {st['sync_mode']}, {st['conflict_policy']}"
    assert st["providers"]["github"]["repo"] == "alice/vault", "bob repointed alice's repository"
    assert alice.push()[0] == 200 and gh.read("alice/vault") is not None


def s1_old_shared_token_is_not_handed_out():
    fresh_github()
    data = Path(tempfile.mkdtemp(prefix="au1_test_"))
    (data / "config.json").write_text(json.dumps({"sync": {"active_provider": "github", "sync_mode": "auto", "github": {
        "enabled": True, "token": ALICE_GH, "target_type": "repo", "repo": "alice/vault", "branch": "main"}}}))
    gh.add_repo("alice/vault")
    srv = server(data_dir=data)
    for name in ("alice", "bob"):
        dev = Device(srv, name).register([item("x", f"{name} item")])
        assert dev.status()["providers"]["github"]["connected"] is False, f"{name} inherited the old shared connection"
        dev.push()
    assert not gh.log, f"the old shared token was used: {gh.log}"


def s1_lookalike_name_is_another_account():
    fresh_github()
    srv = server()
    mike = connected_device(srv, "mike", ALICE_GH, [item("m1", "Mike bank")])
    ok = mike.push()
    assert ok[0] == 200, ok
    before, lookalike = mike.blob(), "mi\u212ae"  # Python lowers the Kelvin sign to "k", SQLite does not
    st, res = request(srv.url, "POST", "/api/vault/init", {"username": lookalike, "password": "stranger password"})
    assert st == 400, f"a name that looks like another account's was accepted: {st} {res}"
    if srv.database_url:
        return
    Device(srv, "stranger").register([item("s1", "Stranger item")])
    srv.query(f"UPDATE users SET username = '{lookalike}' WHERE username = 'stranger'")
    stranger = Device(srv, lookalike).login()
    assert stranger.status()["providers"]["github"]["connected"] is False, "an old account with a lookalike name shares mike's connection"
    stranger.connect(BOB_GH)
    stranger.push(resolution="local")
    assert decrypt(remote_json("bob/vault"), stranger.key)["items"][0]["title"] == "Stranger item", "mike's vault went to the stranger's GitHub"
    assert mike.blob() == before and mike.status()["providers"]["github"]["repo"] == "alice/vault", "the stranger changed mike's vault or connection"


def s1_visitor_gets_no_machine_vault():
    fresh_github()
    data = Path(tempfile.mkdtemp(prefix="au1_test_"))
    (data / "config.json").write_text(json.dumps({"sync": {"active_provider": "github", "sync_mode": "auto", "github": {
        "enabled": True, "token": ALICE_GH, "target_type": "repo", "repo": "alice/vault", "branch": "main"}}}))
    gh.add_repo("alice/vault")
    srv = server(data_dir=data)
    Device(srv, "alice").register([item("a1", "Alice bank")])
    st, res = request(srv.url, "POST", "/api/vault/init", {"password": "visitor password"})
    assert st == 403 and "token" not in res, f"a visitor without an account got the machine's vault and its GitHub connection: {st}"
    assert not gh.log, f"the old shared token was used: {gh.log}"


def s1_a_session_from_before_the_first_account_ends_with_it():
    fresh_github()
    data = Path(tempfile.mkdtemp(prefix="au1_test_"))
    (data / "config.json").write_text(json.dumps({"sync": {"active_provider": "github", "sync_mode": "manual", "github": {
        "enabled": True, "token": ALICE_GH, "target_type": "repo", "repo": "alice/vault", "branch": "main"}}}))
    gh.add_repo("alice/vault")
    srv = server(data_dir=data)
    st, res = request(srv.url, "POST", "/api/auth/zk/local-session", {}, headers={"Origin": "chrome-extension://" + "a" * 32})
    assert st == 200, res
    early = res["token"]
    assert request(srv.url, "GET", "/api/sync/status", token=early)[0] == 200
    Device(srv, "alice").register([item("a1", "Alice bank")])
    for method, path, body in (("GET", "/api/sync/status", None), ("POST", "/api/sync/test", {"provider": "github"}),
                               ("POST", "/api/sync/github/create-repo", {"repo_name": "made-by-visitor"})):
        st, res = request(srv.url, method, path, body, token=early)
        assert st == 401, f"a session nobody signed in to still has the machine's GitHub connection: {method} {path} {st}"
    assert not gh.log, f"the old shared token was used: {gh.log}"


def s1_machine_vault_cannot_be_replaced_by_a_stranger():
    fresh_github()
    srv = server()
    init = lambda password: request(srv.url, "POST", "/api/vault/init", {"password": password})
    assert init("owner password")[0] == 200
    st, res = init("stranger password")
    assert st == 409, f"a second set-up replaced the vault of this machine: {st} {res}"
    assert request(srv.url, "POST", "/api/vault/unlock", {"password": "owner password"})[0] == 200, "the owner cannot open the vault any more"


def s1_a_vault_with_another_key_needs_the_version_it_replaces():
    """A client that mixes up two sessions sends alice's file with bob's sign-in. bob could never open it."""
    fresh_github()
    srv = server()
    alice, bob = Device(srv, "alice").register([item("a1", "Alice bank")]), Device(srv, "bob").register([item("b1", "Bob mail")])
    before = bob.blob()
    for etag in ({"expected_etag": alice.blob()["etag"]}, {}):
        st, res = bob.call("PUT", "/api/vault/blob", {"envelope": alice.blob()["envelope"], **etag})
        assert bob.blob() == before, f"bob's vault was replaced by alice's: {st}"
        assert st == 409, f"expected a rejection, got {st} {res}"
    assert request(srv.url, "POST", "/api/vault/lock", {}, bob.token)[0] == 200 and bob.login().titles() == ["Bob mail"]


def shared_team(owner, member, name="Family"):
    key = {"ct": "x", "epk": "y"}
    st, res = owner.call("POST", "/api/orgs", {"name": name, "wrapped_org_key": key})
    assert st == 201, res
    team, repo = f"/api/orgs/{res['org']['org_id']}", res["org"]["github_repo"]
    st, res = owner.call("POST", f"{team}/members", {"username": member.username, "role": "member", "wrapped_org_key": key})
    assert st == 200, res
    return team, repo


def s1_disconnect_also_ends_the_teams_use_of_the_token():
    fresh_github()
    srv = server()
    alice = connected_device(srv, "alice", ALICE_GH, [item("a1", "Alice bank")])
    bob = Device(srv, "bob").register([item("b1", "Bob mail")])
    team, repo = shared_team(alice, bob)
    save = lambda dev, text: dev.call("PUT", f"{team}/vault", {"ciphertext": text})
    assert save(bob, "first")[0] == 200 and gh.read(repo, "shared-vault.enc") == b"first"
    assert repo not in json.dumps(bob.call("GET", "/api/orgs")[1]), "a member can read the name of the owner's repository"
    st, res = alice.call("POST", "/api/sync/disconnect", {})
    assert st == 200 and res.get("paused_teams") == 1, f"alice is not told that her team stops: {res}"
    calls = len(gh.log)
    st, res = save(bob, "second")
    assert len(gh.log) == calls, "alice's token was used after she disconnected"
    assert ALICE_GH not in str(srv.query("SELECT github_token FROM organizations")), "alice's token is still stored"
    assert st == 409, f"the save has to fail, not land somewhere else: {st} {res}"
    assert bob.call("GET", f"{team}/vault")[0] == 409, "the team vault looks empty instead of unavailable"
    alice.connect(ALICE_GH)
    assert bob.call("GET", f"{team}/vault")[1].get("ciphertext") == "first", "reconnecting did not bring the team vault back"


def s1_a_replaced_token_is_forgotten_everywhere():
    fresh_github()
    srv = server()
    alice = connected_device(srv, "alice", ALICE_GH, [item("a1", "Alice bank")])
    bob = Device(srv, "bob").register([item("b1", "Bob mail")])
    team, _ = shared_team(alice, bob)
    read = lambda: bob.call("GET", f"{team}/vault")
    assert bob.call("PUT", f"{team}/vault", {"ciphertext": "first"})[0] == 200
    stored = lambda token: token in str(srv.query("SELECT config_json FROM sync_accounts") + srv.query("SELECT github_token FROM organizations"))

    gh.tokens["gho_alice_renewed"] = gh.tokens.pop(ALICE_GH)
    alice.connect("gho_alice_renewed")
    assert read()[1].get("ciphertext") == "first", f"the team still uses the token from before alice signed in to GitHub again: {read()}"
    assert not stored(ALICE_GH), "the replaced token is still stored"

    alice.connect(gh.add_user("alice-work"))
    assert not stored("gho_alice_renewed"), "the token of the GitHub account alice left is still stored"
    assert read()[0] == 409, f"the team has to say that it is unavailable: {read()}"

    alice.connect("gho_alice_renewed")
    assert read()[1].get("ciphertext") == "first", "going back to the first GitHub account did not bring the team back"
    st, res = alice.call("POST", "/api/sync/config", {"provider": "github", "config": {"token": BOB_GH, "repo": "bob/vault"}})
    assert st == 200 and not stored("gho_alice_renewed"), "the token replaced through the settings is still stored"


def team_from_before_accounts_had_a_connection(srv, owner, member, repo):
    """The original code gave every team the server's one token and kept its files in that GitHub account."""
    key = {"ct": "x", "epk": "y"}
    st, res = owner.call("POST", "/api/orgs", {"name": repo, "wrapped_org_key": key})
    assert st == 201, res
    org_id = res["org"]["org_id"]
    assert owner.call("POST", f"/api/orgs/{org_id}/members", {"username": member.username, "role": "member", "wrapped_org_key": key})[0] == 200
    gh.write(repo, b"old items", "shared-vault.enc")
    srv.query(f"UPDATE organizations SET github_repo = '{repo}', github_token = '{ALICE_GH}' WHERE org_id = '{org_id}'")
    return f"/api/orgs/{org_id}"


def s1_an_old_team_waits_for_its_owner_instead_of_using_the_shared_token():
    fresh_github()
    srv = server()
    alice, bob = Device(srv, "alice").register([]), Device(srv, "bob").register([])
    bobs = team_from_before_accounts_had_a_connection(srv, bob, alice, "alice/bobs-team")
    alices = team_from_before_accounts_had_a_connection(srv, alice, bob, "alice/alices-team")
    srv.stop()
    srv.start()
    gh.log.clear()
    file = {"encrypted_meta": {"ct": "x"}, "ciphertext": "x", "size_bytes": 1}
    for team in (bobs, alices):
        for method, path, body in [("GET", "vault", None), ("PUT", "vault", {"ciphertext": "new items"}), ("POST", "files", file)]:
            st, res = bob.call(method, f"{team}/{path}", body)
            assert not gh.log, f"{method} {path} used the old shared token: {gh.log}"
            assert (st, res.get("code")) == (409, "team_paused"), f"{method} {path} has to say that the team is paused: {st} {res}"
    assert ALICE_GH not in str(srv.query("SELECT github_token FROM organizations")), "the old shared token is still stored"

    read = lambda team: bob.call("GET", f"{team}/vault")
    alice.connect(ALICE_GH)
    assert read(alices)[1].get("ciphertext") == "old items", "alice connected, and her own team did not come back"
    assert read(bobs)[0] == 409, "alice's connection was lent to a team she does not own"
    bob.connect(BOB_GH)
    assert read(bobs)[0] == 409, "bob's GitHub cannot open the repository, but the team is not paused"
    gh.invite("alice/bobs-team", "bob", can_write=False)
    bob.connect(BOB_GH)
    assert read(bobs)[0] == 409, "bob's GitHub cannot write to the repository, so saves would fail"
    gh.invite("alice/bobs-team", "bob")
    bob.connect(BOB_GH)
    gh.log.clear()
    assert read(bobs)[1].get("ciphertext") == "old items", "bob can open the repository now, and the team did not come back"
    assert bob.call("PUT", f"{bobs}/vault", {"ciphertext": "new items"})[0] == 200
    assert gh.read("alice/bobs-team", "shared-vault.enc") == b"new items"
    assert {call["login"] for call in gh.log} == {"bob"}, f"bob's team used someone else's GitHub: {gh.log}"


def s1_an_old_team_comes_back_however_its_owner_connects():
    fresh_github()
    srv = server()
    alice, bob = Device(srv, "alice").register([]), Device(srv, "bob").register([])
    team = team_from_before_accounts_had_a_connection(srv, bob, alice, "alice/bobs-team")
    srv.stop()
    srv.start()
    gh.invite("alice/bobs-team", "bob")
    gh.add_repo("bob/vault")
    github = {"token": BOB_GH, "repo": "bob/vault", "enabled": True}
    for path, body in [("/api/sync/config", {"provider": "github", "config": github}), ("/api/config", {"sync": {"github": github}})]:
        bob.call("POST", "/api/sync/disconnect", {})
        assert alice.call("GET", f"{team}/vault")[0] == 409, f"before {path}: the team is not paused"
        assert bob.call("POST", path, body)[0] == 200
        assert alice.call("GET", f"{team}/vault")[1].get("ciphertext") == "old items", f"{path}: bob connected, and his team did not come back"


def s1_disconnecting_wins_over_github_requests_under_way():
    fresh_github()
    srv = server()
    alice = connected_device(srv, "alice", ALICE_GH, [item("a1", "Alice bank")])
    bob = Device(srv, "bob").register([])

    def disconnect_during_the_next_request():
        gh.during["POST", "/user/repos"] = lambda: alice.call("POST", "/api/sync/disconnect", {})

    disconnect_during_the_next_request()
    st, res = alice.call("POST", "/api/sync/github/create-repo", {"token": "", "repo_name": "vault"})
    assert alice.status()["providers"]["github"]["connected"] is False, "choosing a repository with the stored token undid the disconnect"
    assert st == 409, f"alice is told that the repository is connected: {st} {res}"
    assert ALICE_GH not in str(srv.query("SELECT config_json FROM sync_accounts")), "alice's token is stored again"

    alice.connect(ALICE_GH)
    disconnect_during_the_next_request()
    team, repo = shared_team(alice, bob)
    gh.log.clear()
    st, res = bob.call("PUT", f"{team}/vault", {"ciphertext": "x"})
    assert not gh.log, f"the new team uses the token alice removed while it was made: {gh.log}"
    assert (st, res.get("code")) == (409, "team_paused"), f"{st} {res}"
    alice.connect(ALICE_GH)
    assert bob.call("PUT", f"{team}/vault", {"ciphertext": "x"})[0] == 200 and gh.read(repo, "shared-vault.enc") == b"x"


def s1_disconnect_forgets_every_stored_token():
    fresh_github()
    srv = server()
    alice = connected_device(srv, "alice", ALICE_GH, [item("a1", "Alice bank")])
    assert alice.call("POST", "/api/sync/provider/select", {"provider": "gitlab"})[0] == 200
    assert alice.call("POST", "/api/sync/disconnect", {})[0] == 200
    assert alice.status()["state"] == "disconnected"
    assert ALICE_GH not in str(srv.query("SELECT config_json FROM sync_accounts")), "shown as disconnected, but the GitHub token is still stored"
    calls = len(gh.log)
    alice.call("POST", "/api/orgs", {"name": "Family", "wrapped_org_key": {"ct": "x", "epk": "y"}})
    assert len(gh.log) == calls, "the GitHub token was used after disconnecting"


def s1_shared_repo_keeps_two_files():
    fresh_github()
    srv = server()
    alice = connected_device(srv, "alice", ALICE_GH, [item("a1", "Alice bank")])
    partner = connected_device(srv, "partner", ALICE_GH, [item("p1", "Partner mail")])
    assert alice.push()[0] == 200
    before = gh.read("alice/vault")
    st, res = partner.push()
    assert gh.read("alice/vault") == before, "a second account on the same repository overwrote the first account's file"
    assert st == 200, f"the second account could not sync: {st} {res}"
    files = gh.repos["alice/vault"]["files"]
    assert len(files) == 2, f"expected one file per account, found {sorted(files)}"
    partner.save([item("p1", "Partner mail 2")])
    assert partner.push()[0] == 200 and alice.pull()[0] == 200
    assert alice.titles() == ["Alice bank"] and partner.titles() == ["Partner mail 2"]


def oauth_open(url, cookie=None, data=None):
    req = urllib.request.Request(url, data=data)
    if cookie:
        req.add_header("Cookie", cookie)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode()


def start_oauth(dev):
    req = urllib.request.Request(dev.server.url + "/api/sync/github/auth-url", data=b"{}", method="POST", headers={
        "Content-Type": "application/json", "Authorization": f"Bearer {dev.token}"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        cookie = (resp.headers.get("Set-Cookie") or "").split(";")[0]
        auth_url = json.loads(resp.read())["auth_url"]
    state = dict(p.split("=", 1) for p in auth_url.split("?", 1)[1].split("&"))["state"]
    return state, cookie


def s1_oauth_connects_only_the_account_that_started_it():
    fresh_github()
    srv = server(env={"GITHUB_CLIENT_ID": "cid", "GITHUB_CLIENT_SECRET": "csecret"})
    alice, bob = Device(srv, "alice").register([]), Device(srv, "bob").register([])
    state, cookie = start_oauth(alice)
    gh.oauth_codes["code-alice"] = "alice"
    st, page = oauth_open(f"{srv.url}/api/sync/github/callback?code=code-alice&state={state}", cookie)
    assert st == 200, f"callback failed: {st} {page[:200]}"
    assert not alice.status()["providers"]["github"]["connected"], "connected without asking: the next person at this browser would connect their GitHub to alice"
    assert "alice" in page, "the question does not name the account"
    st, res = request(srv.url, "POST", "/api/sync/github/confirm", {"state": state, "code": "code-alice"})
    assert st == 200, f"confirm failed: {st} {res}"
    assert alice.status()["providers"]["github"]["repo"] == "alice/au1password-vault", "alice is not connected"
    assert bob.status()["providers"]["github"]["connected"] is False, "alice's sign-in connected bob too"


def s1_oauth_link_cannot_capture_someone_elses_github():
    """bob starts the flow and gets alice to open his link. Her GitHub must not land in his account."""
    fresh_github()
    srv = server(env={"GITHUB_CLIENT_ID": "cid", "GITHUB_CLIENT_SECRET": "csecret"})
    Device(srv, "alice").register([])
    bob = Device(srv, "bob").register([])
    state, _bobs_cookie = start_oauth(bob)
    gh.oauth_codes["code-alice"] = "alice"
    oauth_open(f"{srv.url}/api/sync/github/callback?code=code-alice&state={state}")
    assert "alice/" not in json.dumps(bob.status()), "bob captured alice's GitHub account with a shared link"


def s1_oauth_ends_with_the_session_that_started_it():
    """alice starts to connect and signs out. Whoever uses the browser next finishes GitHub's page with their own account."""
    fresh_github()
    srv = server(env={"GITHUB_CLIENT_ID": "cid", "GITHUB_CLIENT_SECRET": "csecret"})
    alice = Device(srv, "alice").register([item("a1", "Alice bank")])
    for way in ("callback", "confirm"):
        state, cookie = start_oauth(alice)
        assert alice.call("POST", "/api/auth/logout", {})[0] == 200
        gh.oauth_codes["code-bob"] = "bob"
        if way == "callback":
            oauth_open(f"{srv.url}/api/sync/github/callback?code=code-bob&state={state}", cookie)
        else:
            request(srv.url, "POST", "/api/sync/github/confirm", {"state": state, "code": "code-bob"})
        assert "bob/" not in json.dumps(alice.login().status()), f"{way}: alice's account took the GitHub account of the next person"
    assert not gh.repos, f"a repository was made for a sign-in that had ended: {sorted(gh.repos)}"


def s2_auto_pushes_after_save():
    fresh_github()
    srv = server()
    alice = connected_device(srv, "alice", ALICE_GH, [], mode="auto")
    saved = alice.save([item("a1", "Saved in auto mode")])
    assert eventually(lambda: gh.read("alice/vault") and remote_json("alice/vault") == saved), "the save never reached GitHub"
    assert eventually(lambda: alice.status().get("state") == "synced"), f"state is {alice.status().get('state')}"
    second = alice.save([item("a1", "Second save")])
    assert eventually(lambda: remote_json("alice/vault") == second), "the second save never reached GitHub"


def s2_manual_never_pushes_alone():
    fresh_github()
    srv = server(env={"AU1_SYNC_INTERVAL_SECONDS": "1"})
    alice = connected_device(srv, "alice", ALICE_GH, [], mode="manual")
    alice.save([item("a1", "Manual mode")])
    time.sleep(4)
    assert not gh.puts(), f"manual mode pushed by itself: {gh.puts()}"
    assert alice.status().get("state") == "pending", f"unpushed changes are not reported: {alice.status().get('state')}"
    assert alice.push()[0] == 200 and len(gh.puts("alice/vault")) == 1


def s2_periodic_pushes_on_schedule():
    fresh_github()
    srv = server(env={"AU1_SYNC_INTERVAL_SECONDS": "3"})
    alice = connected_device(srv, "alice", ALICE_GH, [], mode="periodic")
    assert alice.push()[0] == 200
    n = len(gh.puts())
    saved = alice.save([item("a1", "Periodic mode")])
    time.sleep(1)
    assert len(gh.puts()) == n, "periodic mode pushed immediately instead of waiting for its round"
    assert eventually(lambda: remote_json("alice/vault") == saved, timeout=10), "no push happened on schedule"
    rounds = len(gh.puts())
    time.sleep(5)
    assert len(gh.puts()) == rounds, "periodic mode pushes again when nothing changed"


def s2_pending_change_survives_restart():
    fresh_github()
    srv = server()
    alice = connected_device(srv, "alice", ALICE_GH, [], mode="auto")
    assert eventually(lambda: gh.read("alice/vault")), "auto mode did not push after connecting"
    gh.offline = True
    try:
        saved = alice.save([item("a1", "Saved while GitHub is down")])
        assert eventually(lambda: alice.status().get("state") == "error"), f"state is {alice.status().get('state')}"
        srv.stop()
    finally:
        gh.offline = False
    srv.start()
    assert eventually(lambda: remote_json("alice/vault") == saved, timeout=15), "the pending change was forgotten after a restart"


def s2_failed_push_is_tried_again():
    fresh_github()
    srv = server(env={"AU1_SYNC_INTERVAL_SECONDS": "1"})
    alice = connected_device(srv, "alice", ALICE_GH, [], mode="auto")
    assert eventually(lambda: gh.read("alice/vault")), "auto mode did not push after connecting"
    gh.offline = True
    try:
        saved = alice.save([item("a1", "Saved while GitHub is down")])
        assert eventually(lambda: alice.status().get("state") == "error"), f"state is {alice.status().get('state')}"
    finally:
        gh.offline = False
    assert eventually(lambda: remote_json("alice/vault") == saved, timeout=45, every=1), "the failed push was never tried again"


def s2_machine_vault_is_pushed_too():
    fresh_github()
    srv = server(env={"AU1_SYNC_INTERVAL_SECONDS": "1"})
    st, res = request(srv.url, "POST", "/api/vault/init", {"password": "owner password"})
    assert st == 200, res
    gh.add_repo("alice/vault")
    github = {"enabled": True, "token": ALICE_GH, "target_type": "repo", "repo": "alice/vault", "branch": "main", "file_path": "vault.enc"}
    st, res = request(srv.url, "POST", "/api/config", {"sync": {"active_provider": "github", "sync_mode": "auto", "github": github}}, token=res["token"])
    assert st == 200, res
    assert eventually(lambda: gh.read("alice/vault")), "the vault of this machine was not pushed after auto mode was turned on"


def two_machines(policy, mode="manual"):
    """The same account on two servers that started from one copy of the data, synced through one repository."""
    fresh_github()
    one = server()
    a = connected_device(one, "alice", ALICE_GH, [item("base", "Shared item")], mode=mode, policy=policy)
    assert a.push()[0] == 200
    one.stop()
    two = server(copy_of=one)
    one.start()
    b = Device(two, "alice").login()
    return a, b


def diverge(policy):
    a, b = two_machines(policy)
    a.save([item("base", "Shared item"), item("a", "Edit on machine A")])
    assert a.push()[0] == 200
    b.save([item("base", "Shared item"), item("b", "Edit on machine B")])
    return a, b


def s3_prompt_changes_nothing_until_asked():
    a, b = diverge("prompt")
    cloud = gh.read("alice/vault")
    for name, call in (("push", b.push), ("pull", b.pull)):
        st, res = call()
        assert "Edit on machine B" in b.titles(), f"{name} dropped the unpushed edit"
        assert gh.read("alice/vault") == cloud, f"{name} overwrote machine A's edit in the cloud"
        assert st == 409 and res.get("code") == "sync_conflict", f"{name} did not report a conflict: {st} {res}"
    assert b.status().get("state") == "conflict", f"status shows {b.status().get('state')}"


def s3_prompt_answers():
    a, b = diverge("prompt")
    st, res = b.pull(resolution="merge")
    assert st == 200, f"merge failed: {st} {res}"
    assert b.titles() == ["Edit on machine A", "Edit on machine B", "Shared item"], b.titles()
    assert b.push()[0] == 200 and a.pull()[0] == 200
    assert a.titles() == b.titles(), "machines differ after a merge"
    a, b = diverge("prompt")
    assert b.pull(resolution="cloud")[0] == 200 and "Edit on machine A" in b.titles()
    a, b = diverge("prompt")
    assert b.push(resolution="local")[0] == 200 and a.pull()[0] == 200 and "Edit on machine B" in a.titles()


def s3_cloud_wins():
    a, b = diverge("cloud")
    cloud = gh.read("alice/vault")
    b.push()
    assert gh.read("alice/vault") == cloud, "push overwrote the cloud although the cloud should win"
    st, res = b.pull()
    assert st == 200 and b.titles() == ["Edit on machine A", "Shared item"], f"{st} {b.titles()}"
    assert res.get("replaced_unpushed") is True, "the replaced edit was not reported"
    assert_recoverable(b, "Edit on machine B")


def s3_local_wins():
    a, b = diverge("local")
    st, res = b.pull()
    assert "Edit on machine B" in b.titles(), "pull replaced local data although local should win"
    assert res.get("status") == "kept_local", f"pull did not say that it kept local data: {res}"
    st, res = b.push()
    assert st == 200 and remote_json("alice/vault") == b.blob()["envelope"], f"local did not win: {st} {res}"
    assert res.get("overwrote_cloud") is True, "the replaced cloud version was not reported"
    assert_recoverable(b, "Edit on machine A")


def assert_recoverable(dev, title):
    st, res = dev.call("GET", "/api/sync/snapshots")
    assert st == 200 and res["snapshots"], f"no earlier version was kept: {st} {res}"
    st, snap = dev.call("GET", f"/api/sync/snapshots/{res['snapshots'][0]['id']}")
    assert st == 200 and title in [i["title"] for i in decrypt(snap["envelope"], dev.key)["items"]], "the replaced data is gone"


def s3_clean_machine_fast_forwards():
    a, b = two_machines("prompt")
    a.save([item("base", "Shared item"), item("a", "Edit on machine A")])
    assert a.push()[0] == 200
    st, res = b.pull()
    assert st == 200 and b.titles() == ["Edit on machine A", "Shared item"], f"{st} {res} {b.titles()}"
    assert b.status().get("state") == "synced", f"up to date, but status shows {b.status().get('state')}"


def s3_pull_keeps_unpushed_edit():
    for policy in ("prompt", "cloud", "local"):
        fresh_github()
        alice = connected_device(server(), "alice", ALICE_GH, [item("a1", "First")], policy=policy)
        assert alice.push()[0] == 200
        alice.save([item("a1", "First"), item("a2", "Not pushed yet")])
        alice.pull()
        assert "Not pushed yet" in alice.titles(), f"{policy}: pull deleted an edit that was never pushed"


def s3_save_during_pull_is_not_lost():
    a, b = two_machines("prompt")
    a.save([item("a", "Edit on machine A")])
    a.push()
    st, ready = b.call("POST", "/api/sync/pull", {})
    assert b.titles() == ["Shared item"], "pull replaced the vault before this device had opened the cloud file"
    b.save([item("b", "Saved during the pull")])
    st, res = b.call("POST", "/api/sync/commit", {
        "envelope": ready.get("envelope"), "expected_etag": ready.get("expected_etag"), "revision": ready.get("revision")})
    assert b.titles() == ["Saved during the pull"], f"the pull overwrote a save made meanwhile: {b.titles()}"
    assert st == 409, f"stale commit returned {st}"


def s3_merge_gets_the_last_common_version():
    a, b = two_machines("prompt")
    common = remote_json("alice/vault")
    a.save([item("a", "Edit on machine A")])
    a.push()
    b.save([item("b", "First edit on machine B")])
    b.save([item("b", "Second edit on machine B")])
    st, ready = b.call("POST", "/api/sync/pull", {"resolution": "merge"})
    assert st == 200 and ready.get("mode") == "merge", f"{st} {ready}"
    assert ready.get("base") == common, "the client cannot tell a deleted item from a new one without the last common version"


def s3_restore_brings_an_earlier_version_back():
    a, b = diverge("cloud")
    assert b.pull()[0] == 200
    pulled = b.blob()
    lost = b.status()["notice"]["snapshot_id"]
    st, res = b.call("POST", "/api/sync/snapshots/restore", {"id": lost, "expected_etag": "0" * 64})
    assert st == 409 and b.blob()["etag"] == pulled["etag"], f"restore ignored a save made meanwhile: {st} {res}"
    st, res = b.call("POST", "/api/sync/snapshots/restore", {"id": lost, "expected_etag": pulled["etag"]})
    assert st == 200 and res["etag"] == b.blob()["etag"], f"{st} {res}"
    assert b.titles() == ["Edit on machine B", "Shared item"], b.titles()
    assert pulled["etag"] in [v["id"] for v in b.call("GET", "/api/sync/snapshots")[1]["snapshots"]], "the replaced version was not kept"
    st, _ = b.call("POST", "/api/sync/snapshots/restore", {"id": "missing", "expected_etag": res["etag"]})
    assert st == 404, st


def s4_large_vault_round_trip():
    a, b = two_machines("prompt")
    saved = a.save([item("big", "Large", notes=base64.b64encode(os.urandom(2_500_000)).decode())])
    assert a.push()[0] == 200
    pushed = gh.read("alice/vault")
    assert len(pushed) > 3_000_000, len(pushed)
    st, res = b.pull()
    assert st == 200, f"pull of a {len(pushed)} byte file failed: {st} {res.get('error')}"
    stored = b.server.query("SELECT envelope FROM users WHERE username = 'alice'")[0][0].encode()
    assert stored == pushed, "bytes differ between GitHub and the restored vault"
    assert b.blob()["envelope"] == saved and b.vault() == a.vault()
    a.save([item("big", "Large again", notes="x" * 1_500_000)])
    assert a.push()[0] == 200, "a large file cannot be updated a second time"


def s5_bad_files_are_rejected():
    fresh_github()
    srv = server()
    alice = connected_device(srv, "alice", ALICE_GH, [item("a1", "Alice bank")], policy="cloud")
    bob = Device(srv, "bob").register([item("b1", "Bob mail")])
    assert alice.push()[0] == 200
    good, bobs = alice.blob()["envelope"], bob.blob()["envelope"]
    flipped = bytearray(base64.b64decode(good["ciphertext_base64"]))
    flipped[len(flipped) // 2] ^= 1
    cases = {
        "another account's file": bobs,
        "another account's file with alice's key header": {**bobs, "kdf": good["kdf"]},
        "one flipped bit": {**good, "ciphertext_base64": base64.b64encode(bytes(flipped)).decode()},
        "changed tag": {**good, "cipher": {**good["cipher"], "tag_base64": base64.b64encode(b"0" * 16).decode()}},
        "missing ciphertext": {k: v for k, v in good.items() if k != "ciphertext_base64"},
        "plaintext vault": {"items": [{"title": "injected"}]},
        "JSON list": [1, 2, 3],
    }
    raws = {k: json.dumps(v).encode() for k, v in cases.items()}
    raws.update({"truncated file": json.dumps(good).encode()[:-40], "empty file": b"", "binary": os.urandom(4096)})
    before = alice.blob()
    for name, raw in raws.items():
        gh.write("alice/vault", raw)
        st, res = alice.pull()
        after = alice.blob()
        assert after["envelope"] == before["envelope"], f"{name}: the vault was replaced"
        assert st in (409, 422), f"{name}: expected a rejection, got {st} {res}"
        assert alice.titles() == ["Alice bank"], name


def changed_around(good):
    """Files whose vault still opens, while something next to it was changed. Nothing there is covered by the encryption."""
    text = json.dumps(good)
    deep = "[" * 100_000 + "]" * 100_000
    count = f'"item_count": {good["meta"]["item_count"]}'
    assert count in text
    return {
        "other iteration count": json.dumps({**good, "kdf": {**good["kdf"], "iterations": good["kdf"]["iterations"] + 1}}),
        "unknown field": json.dumps({**good, "note": "<img src=x onerror=alert(1)>"}),
        "unknown field in meta": json.dumps({**good, "meta": {**good["meta"], "note": "\ud800"}}),
        "HTML as a number": text.replace(count, '"item_count": "<img src=x onerror=alert(1)>"'),
        "number too large to store": text.replace(count, f'"item_count": {2 ** 70}'),
        "NaN": text.replace(count, '"item_count": NaN'),
        "Infinity": text.replace(count, '"item_count": -Infinity'),
        "endless iteration count": text.replace(f'"iterations": {good["kdf"]["iterations"]}', '"iterations": 1e400'),
        "version 1.0": text.replace('"version": 1,', '"version": 1.0,'),
        "one field twice": text[:-1] + ', "format": "au1password-vault-v1"}',
        "endless nesting": deep,
        "endless nesting in meta": text.replace(count, f'{count}, "deep": {deep}'),
        "wrong types": json.dumps({**good, "kdf": [1, 2]}),
    }


def s5_changed_details_around_the_vault_are_refused():
    fresh_github()
    srv = server()
    alice = connected_device(srv, "alice", ALICE_GH, [item("a1", "Alice bank")], policy="cloud")
    old_client = Device(srv, "olduser")
    st, res = request(srv.url, "POST", "/api/auth/register", {"username": "olduser", "password": old_client.password})
    assert st == 200, res
    old_client.token = res["token"]
    old_client.connect(BOB_GH)
    old_client.settings(sync_mode="manual", conflict_policy="cloud")
    for dev, repo in ((alice, "alice/vault"), (old_client, "bob/vault")):
        assert dev.push()[0] == 200
        before = dev.blob()
        newer = {**before["envelope"], "meta": {**before["envelope"]["meta"], "last_modified": int(time.time()) + 60}}
        for name, text in changed_around(newer).items():
            gh.write(repo, text.encode())
            st, res = dev.pull(resolution="cloud")
            assert dev.blob() == before, f"{dev.username}, {name}: the vault was replaced"
            assert st in (409, 422), f"{dev.username}, {name}: expected a rejection, got {st} {res}"
    assert Device(srv, "alice").login().titles() == ["Alice bank"]
    assert request(srv.url, "POST", "/api/vault/unlock", {"username": "olduser", "password": old_client.password})[0] == 200


def s5_a_file_that_opens_but_holds_no_vault_is_refused():
    """Only a session whose key the server holds. The browser tests cover the clients that open the file themselves."""
    fresh_github()
    srv = server()
    old_client = Device(srv, "olduser")
    st, res = request(srv.url, "POST", "/api/auth/register", {"username": "olduser", "password": old_client.password})
    assert st == 200, res
    old_client.token = res["token"]
    old_client.connect(BOB_GH)
    old_client.settings(sync_mode="manual", conflict_policy="cloud")
    assert old_client.push()[0] == 200
    before = old_client.blob()
    kdf = before["envelope"]["kdf"]
    key = old_client.derive(unb64(kdf["salt_base64"]), kdf["iterations"])
    for vault in ({"items": "damaged"}, {"items": {"a1": {}}}, {"items": ["a1"]}, {"items": [], "folders": "damaged"}, {}, [], None):
        gh.write("bob/vault", json.dumps({**before["envelope"], **seal(json.dumps(vault).encode(), key)}).encode())
        st, res = old_client.pull(resolution="cloud")
        assert old_client.blob() == before, f"{vault}: the vault was replaced"
        assert st == 422, f"{vault}: expected a rejection, got {st} {res}"


def s5_foreign_file_is_never_overwritten():
    fresh_github()
    srv = server()
    alice = connected_device(srv, "alice", ALICE_GH, [item("a1", "Alice bank")], policy="local")
    bob = Device(srv, "bob").register([item("b1", "Bob mail")])
    assert alice.push()[0] == 200
    foreign = json.dumps(bob.blob()["envelope"]).encode()
    gh.write("alice/vault", foreign)
    alice.save([item("a1", "Alice bank 2")])
    st, _ = alice.push()
    assert gh.read("alice/vault") == foreign, "push destroyed another account's file"
    assert st == 409, f"push onto another account's file returned {st}"


def s6_status_tells_the_truth():
    fresh_github()
    srv = server()
    alice = Device(srv, "alice").register([item("a1", "Alice bank")])
    assert alice.status().get("state") == "disconnected", f"before connecting: {alice.status().get('state')}"
    alice.connect(ALICE_GH)
    alice.settings(sync_mode="manual", conflict_policy="local")
    assert alice.status().get("state") == "pending", f"connected, never pushed: {alice.status().get('state')}"
    assert alice.push()[0] == 200
    st = alice.status()
    assert st["state"] == "synced" and st["last_push_at"], st["state"]
    alice.save([item("a1", "Changed")])
    gh.fail_puts = [500]
    code, _ = alice.push()
    st = alice.status()
    assert code >= 500 and st["state"] == "error" and st["last_error"]["message"], f"{code} {st['state']}"
    assert alice.push()[0] == 200 and alice.status()["state"] == "synced" and not alice.status()["last_error"]
    code, _ = alice.call("POST", "/api/sync/disconnect", {})
    st = alice.status()
    assert code == 200 and st["state"] == "disconnected" and st["providers"]["github"]["repo"] == "", st["state"]
    assert alice.push()[0] == 400
    srv.restart()
    alice.login()
    st = alice.status()
    assert (st["sync_mode"], st["conflict_policy"], st["state"]) == ("manual", "local", "disconnected"), "settings were lost"


def s6_a_file_that_does_not_open_is_an_error():
    fresh_github()
    srv = server()
    alice = connected_device(srv, "alice", ALICE_GH, [item("a1", "Alice bank")])
    assert alice.push()[0] == 200
    good = alice.blob()["envelope"]
    broken = {**good, "cipher": {**good["cipher"], "tag_base64": base64.b64encode(b"0" * 16).decode()}}
    gh.write("alice/vault", json.dumps(broken).encode())
    assert alice.pull()[0] == 422
    status = alice.status()
    assert (status["state"], (status["last_error"] or {}).get("code")) == ("error", "remote_unreadable"), f"after a file that does not open: {status['state']}"
    gh.write("alice/vault", json.dumps(good).encode())
    alice.pull()
    assert alice.status()["state"] == "synced", "the error stays after the file was repaired"


def s6_revoked_token_asks_to_reconnect():
    fresh_github()
    srv = server()
    alice = connected_device(srv, "alice", ALICE_GH, [item("a1", "Alice bank")])
    gh.tokens.pop(ALICE_GH)
    try:
        alice.push()
        st = alice.status()
        assert st.get("state") == "error" and st["last_error"]["code"] == "auth_failed", f"after a rejected token: {st.get('state')}"
    finally:
        gh.tokens[ALICE_GH] = "alice"


def s6_public_repo_is_refused():
    fresh_github()
    gh.add_repo("alice/vault", private=False)
    srv = server()
    alice = Device(srv, "alice").register([])
    st, _ = alice.call("POST", "/api/sync/github/create-repo", {"token": ALICE_GH, "repo_name": "vault"})
    assert st == 400 and alice.status()["providers"]["github"]["connected"] is False, "a public repository was accepted"


CHECKS = [
    ("S1 status, repo and token of one account are invisible to another", s1_status_is_private),
    ("S1 push and pull of one account never touch another account", s1_push_and_pull_do_not_cross),
    ("S1 no request of one account uses another account's token", s1_no_borrowed_token),
    ("S1 settings of one account do not change another account", s1_settings_do_not_cross),
    ("S1 the old server-wide token is not given to any account", s1_old_shared_token_is_not_handed_out),
    ("S1 a lookalike user name is another account", s1_lookalike_name_is_another_account),
    ("S1 a visitor without an account gets no machine vault or token", s1_visitor_gets_no_machine_vault),
    ("S1 a session from before the first account ends with it", s1_a_session_from_before_the_first_account_ends_with_it),
    ("S1 a stranger cannot replace the vault of this machine", s1_machine_vault_cannot_be_replaced_by_a_stranger),
    ("S1 a vault with another key must name the version it replaces", s1_a_vault_with_another_key_needs_the_version_it_replaces),
    ("S1 disconnecting also ends the team's use of the token", s1_disconnect_also_ends_the_teams_use_of_the_token),
    ("S1 a replaced GitHub token is forgotten, also by the teams", s1_a_replaced_token_is_forgotten_everywhere),
    ("S1 an old team waits for its owner instead of using the shared token", s1_an_old_team_waits_for_its_owner_instead_of_using_the_shared_token),
    ("S1 an old team comes back however its owner connects", s1_an_old_team_comes_back_however_its_owner_connects),
    ("S1 disconnecting wins over GitHub requests that are under way", s1_disconnecting_wins_over_github_requests_under_way),
    ("S1 disconnecting forgets every stored token", s1_disconnect_forgets_every_stored_token),
    ("S1 two accounts sharing one repository keep separate files", s1_shared_repo_keeps_two_files),
    ("S1 GitHub sign-in connects only the account that started it", s1_oauth_connects_only_the_account_that_started_it),
    ("S1 a sign-in link cannot capture another person's GitHub", s1_oauth_link_cannot_capture_someone_elses_github),
    ("S1 signing out ends a GitHub sign-in that is under way", s1_oauth_ends_with_the_session_that_started_it),
    ("S2 auto pushes after a save", s2_auto_pushes_after_save),
    ("S2 manual never pushes by itself", s2_manual_never_pushes_alone),
    ("S2 periodic pushes on schedule and only when something changed", s2_periodic_pushes_on_schedule),
    ("S2 a push that failed is tried again by itself", s2_failed_push_is_tried_again),
    ("S2 the vault of the machine itself is pushed too", s2_machine_vault_is_pushed_too),
    ("S2 a pending change is pushed after a restart", s2_pending_change_survives_restart),
    ("S3 prompt: nothing changes until the user answers", s3_prompt_changes_nothing_until_asked),
    ("S3 prompt: merge, cloud and local answers do what they say", s3_prompt_answers),
    ("S3 cloud wins, and the replaced edit is reported and kept", s3_cloud_wins),
    ("S3 local wins, and the replaced cloud version is reported and kept", s3_local_wins),
    ("S3 a machine without local edits just takes the newer version", s3_clean_machine_fast_forwards),
    ("S3 pull keeps an edit that was never pushed", s3_pull_keeps_unpushed_edit),
    ("S3 a save made during a pull is not overwritten", s3_save_during_pull_is_not_lost),
    ("S3 a merge is given the last version both sides had", s3_merge_gets_the_last_common_version),
    ("S3 an earlier version can be restored", s3_restore_brings_an_earlier_version_back),
    ("S4 a vault over 1 MB comes back byte for byte", s4_large_vault_round_trip),
    ("S5 damaged files and files of other accounts are rejected", s5_bad_files_are_rejected),
    ("S5 a file with changed details around the vault is refused", s5_changed_details_around_the_vault_are_refused),
    ("S5 a file that opens but holds no vault is refused", s5_a_file_that_opens_but_holds_no_vault_is_refused),
    ("S5 another account's file is never overwritten", s5_foreign_file_is_never_overwritten),
    ("S6 status follows connect, failed push, disconnect and restart", s6_status_tells_the_truth),
    ("S6 a cloud file that does not open is shown as an error", s6_a_file_that_does_not_open_is_an_error),
    ("S6 a revoked token is reported as such", s6_revoked_token_asks_to_reconnect),
    ("S6 a public repository is refused", s6_public_repo_is_refused),
]

if __name__ == "__main__":
    sys.exit(run_checks(f"GitHub sync ({ROOT})", CHECKS))
