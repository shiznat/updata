"""Smoke tests for updata — no pytest required.

Run:  .venv/bin/python tests/test_smoke.py

Covers:
  1. apt list parser (synthetic + security detection)
  2. upgrade command builders
  3. Full app flow through Flask's test client with a fake SSH layer:
     dashboard render -> check job -> package state -> upgrade job ->
     reboot flag -> 400/409 guards.
"""

import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import updata.ssh as ssh_mod  # noqa: E402
from updata import apt  # noqa: E402

# ---------------------------------------------------------------- fixtures ---

SAMPLE_APT_LIST = """\
Listing...
acl/jammy-upgrade 2.3.1-3 amd64 [upgradable from: 2.3.1-2]
bash/jammy-security 5.1-6ubuntu1.1 amd64 [upgradable from: 5.1-6ubuntu1]
libssl3/jammy-updates 3:3.0.2-0ubuntu1.10 amd64 [upgradable from: 3:3.0.2-0ubuntu1.9]
openssl/jammy-security 3:3.0.2-0ubuntu1.10 amd64 [upgradable from: 3:3.0.2-0ubuntu1.9]
pve-manager/bookworm 8.2.7 amd64 [upgradable from: 8.2.6]
"""


class FakeSSH:
    """Drop-in for SSHHost backed by canned command outputs."""

    delay = 0.0

    def __init__(self, host):
        self.host = host

    def _maybe_sleep(self):
        if self.delay:
            time.sleep(self.delay)

    def run(self, cmd, timeout=300):
        self._maybe_sleep()
        if cmd == apt.LIST_CMD:
            return 0, SAMPLE_APT_LIST, ""
        if cmd == apt.REBOOT_CHECK:
            return 0, "reboot required\n", ""
        return 0, "", ""

    def stream(self, cmd, on_line, idle_timeout=3600):
        self._maybe_sleep()
        if cmd.startswith("apt-get update"):
            on_line("Hit:1 http://archive.ubuntu.com jammy InRelease")
            on_line("Reading package lists... Done")
            return 0
        if "--only-upgrade" in cmd:
            on_line("Reading package lists... Done")
            on_line("Unpacking bash (5.1-6ubuntu1.1) ...")
            on_line("Setting up bash (5.1-6ubuntu1.1) ...")
            return 0
        if "dist-upgrade" in cmd:
            on_line("Reading package lists... Done")
            on_line("23 upgraded, 0 newly installed, 0 to remove")
            return 0
        return 0


# ------------------------------------------------------------------- tests ---

failures = []


def check(name, cond, detail=""):
    status = "ok " if cond else "FAIL"
    print(f"  [{status}] {name}" + (f"  — {detail}" if detail and not cond else ""))
    if not cond:
        failures.append(name)


def test_parser():
    print("parser:")
    pkgs = apt.parse_upgradable(SAMPLE_APT_LIST)
    check("count", len(pkgs) == 5, f"got {len(pkgs)}")
    check("sorted", [p.name for p in pkgs] == sorted(p.name for p in pkgs))
    bash = next(p for p in pkgs if p.name == "bash")
    check("bash version", bash.version == "5.1-6ubuntu1.1")
    check("bash old", bash.old_version == "5.1-6ubuntu1")
    check("bash security", bash.security)
    check("acl not security", not next(p for p in pkgs if p.name == "acl").security)
    check("pve origin", next(p for p in pkgs if p.name == "pve-manager").origin == "bookworm")
    check("empty input", apt.parse_upgradable("Listing...\n") == [])


def test_cmds():
    print("commands:")
    c1 = apt.upgrade_cmd(["bash", "acl"])
    check("selected cmd", "--only-upgrade install bash acl" in c1 and c1.startswith("DEBIAN_FRONTEND"), c1)
    c2 = apt.upgrade_cmd(None)
    check("all cmd", c2.endswith("dist-upgrade") and "--only-upgrade" not in c2, c2)
    check("confold", "--force-confold" in c1)


def test_app():
    print("app flow:")
    import os
    import tempfile

    # temp hosts.yaml: one fake host + one slow host
    tmp = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False)
    tmp.write(
        "hosts:\n"
        "  - name: fake\n"
        "    host: 10.9.9.9\n"
        "    user: root\n"
        "  - name: slow\n"
        "    host: 10.9.9.10\n"
        "    user: root\n"
    )
    tmp.close()
    os.environ["UPDATA_HOSTS"] = tmp.name

    # patch SSH layer; 'slow' host sleeps so we can catch the 409 guard
    ssh_mod.SSHHost = FakeSSH
    import updata.app as app_mod

    orig_init = FakeSSH.__init__

    def delayed_init(self, host):
        orig_init(self, host)
        if host.name == "slow":
            self.delay = 1.5

    FakeSSH.__init__ = delayed_init

    app = app_mod.create_app()
    app.testing = True
    client = app.test_client()

    r = client.get("/")
    check("dashboard 200", r.status_code == 200)
    body = r.get_data(as_text=True)
    check("dashboard lists hosts", "fake" in body and "slow" in body)

    # check job on 'fake'
    r = client.post("/h/fake/check")
    check("check submitted", r.status_code == 200)
    jid = r.get_json()["job"]["id"]

    # upgrade while check is running -> 409 (slow host proves the guard works
    # independently, but 'fake' check is fast; use 'slow' for the 409 test)
    r = client.post("/h/slow/check")
    check("slow check submitted", r.status_code == 200)
    r = client.post("/h/slow/upgrade", json={"all": True})
    check("409 while running", r.status_code == 409, f"got {r.status_code}")

    # wait for fake's job
    for _ in range(50):
        r = client.get("/api/host/fake/active")
        if r.get_json()["job"] is None:
            break
        time.sleep(0.1)
    r = client.get(f"/api/jobs/{jid}")
    job = r.get_json()["job"]
    check("job done", job["status"] == "done", job["status"])
    check("job logged lines", len(job["log"]) > 2, f"{len(job['log'])} lines")
    check("job mentions count", any("5 upgradable" in l["text"] for l in job["log"]))

    # host page shows packages
    r = client.get("/h/fake")
    body = r.get_data(as_text=True)
    check("host page 200", r.status_code == 200)
    check("page has packages", "libssl3" in body and "pve-manager" in body)
    check("page has security tag", "tag-sec" in body)

    # upgrade selected
    r = client.post("/h/fake/upgrade", json={"packages": ["bash", "acl"]})
    check("upgrade submitted", r.status_code == 200)
    uid = r.get_json()["job"]["id"]
    for _ in range(50):
        r = client.get(f"/api/jobs/{uid}")
        job = r.get_json()["job"]
        if job["status"] != "running":
            break
        time.sleep(0.1)
    check("upgrade done", job["status"] == "done", job["status"])
    check("upgrade rc 0", job["rc"] == 0)
    check("reboot flagged", job["reboot_required"] is True)
    check("upgrade log", any("exited with 0" in l["text"] for l in job["log"]))

    # upgrade guards
    r = client.post("/h/fake/upgrade", json={})
    check("400 no packages", r.status_code == 400, f"got {r.status_code}")
    r = client.get("/h/nope")
    check("404 unknown host", r.status_code == 404)

    # job page
    r = client.get(f"/job/{uid}")
    check("job page 200", r.status_code == 200)

    Path(tmp.name).unlink()


test_parser()
test_cmds()
test_app()

print()
if failures:
    print(f"FAILED: {len(failures)}: {failures}")
    sys.exit(1)
print("ALL PASS")