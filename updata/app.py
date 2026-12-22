"""Flask app: dashboard, host detail, host management, reboots, job API."""

import re
import time
from dataclasses import dataclass, field

from flask import Flask, abort, jsonify, redirect, render_template, request, url_for

from . import apt, ssh
from .backends import CheckResult, get_backend
from .history import History
from .hosts import Host
from .keys import KeyManager
from . import jobs as jobs_mod
from .store import HostStore, NAME_RE


@dataclass
class HostState:
    items: list = field(default_factory=list)  # list[UpdateItem]
    info: dict = field(default_factory=dict)
    checked_at: float | None = None
    error: str | None = None
    reboot_required: bool = False
    reboot_pkgs: list = field(default_factory=list)


def parse_host_form(f, existing: Host | None = None):
    """Parse the add/edit host form. Returns (Host | None, errors dict).

    On edit, blank password fields mean "keep the existing value".
    """
    errors: dict[str, str] = {}
    name = (f.get("name") or "").strip()
    if not name:
        errors["name"] = "required"
    elif not NAME_RE.match(name):
        errors["name"] = "letters, digits, '-' and '_' only"

    addr = (f.get("host") or "").strip() or name
    try:
        port = int(f.get("port") or 22)
        if not 1 <= port <= 65535:
            raise ValueError
    except ValueError:
        errors["port"] = "must be 1-65535"
        port = 22

    htype = (f.get("type") or "apt").strip().lower()
    if htype not in ("apt", "qnap"):
        errors["type"] = "must be 'apt' or 'qnap'"
        htype = "apt"

    user = (f.get("user") or "root").strip() or "root"
    sudo = f.get("sudo") == "on"
    labels = [s.strip() for s in (f.get("labels") or "").split(",") if s.strip()]

    pw = f.get("password") or None
    spw = f.get("sudo_password") or None
    if existing is not None:
        if pw is None:
            pw = existing.password
        if spw is None:
            spw = existing.sudo_password

    host = Host(
        name=name,
        host=addr,
        port=port,
        user=user,
        key_file=(f.get("key_file") or "").strip() or None,
        password=pw,
        sudo=sudo,
        sudo_password=spw,
        labels=labels,
        type=htype,
        firmware_image=(f.get("firmware_image") or "").strip() or None,
    )
    return (None if errors else host), errors


def create_app() -> Flask:
    app = Flask(__name__)
    store = HostStore()
    hist = History()
    km = KeyManager()
    states: dict[str, HostState] = {name: HostState() for name in store.hosts}
    mgr = jobs_mod.JobManager()

    # -- helpers ---------------------------------------------------------------

    def get_host(name: str) -> Host:
        h = store.get(name)
        if h is None:
            abort(404, f"unknown host: {name}")
        return h

    def store_result(job, host: Host, result: CheckResult) -> None:
        st = states[host.name]
        st.items = result.items
        st.info = result.info
        st.error = result.error
        st.reboot_required = result.reboot_required
        st.reboot_pkgs = result.reboot_pkgs
        st.checked_at = time.time()

    # -- job bodies --------------------------------------------------------------

    def job_check(job) -> None:
        backend = get_backend(job.host_obj)
        try:
            result = backend.check(job)
        except Exception as exc:  # noqa: BLE001
            states[job.host].error = f"{type(exc).__name__}: {exc}"
            raise
        store_result(job, job.host_obj, result)
        job.line(f"{len(result.items)} update item(s) found")
        if result.reboot_required:
            job.line("reboot required (from a previously installed update)")
        hist.record(job.host, "check", count=len(result.items),
                    reboot_required=result.reboot_required)

    def job_upgrade(job) -> None:
        backend = get_backend(job.host_obj)
        backend.upgrade(job, job.packages)
        # refresh listing
        result = None
        try:
            result = backend.check(job)
            store_result(job, job.host_obj, result)
            job.line(f"post-update: {len(result.items)} item(s) remaining")
        except Exception as exc:  # noqa: BLE001
            job.line(f"post-update refresh failed: {exc}")
        hist.record(job.host, "upgrade",
                    packages=job.packages or "all",
                    rc=job.rc,
                    reboot_required=job.reboot_required,
                    remaining=len(result.items) if result else None)

    def job_reboot(job) -> None:
        host = job.host_obj
        h = ssh.SSHHost(host)
        hist.record(host.name, "reboot", reason="manual")
        job.line(f"issuing reboot on {host.name}")
        try:
            rc = h.stream("reboot", job.line)
            job.line(f"reboot command exited {rc}")
        except Exception as exc:  # noqa: BLE001
            job.line(f"connection closed ({type(exc).__name__}) — expected during reboot")
        job.line("waiting for host to come back (up to 15 min)")
        if h.wait_online(timeout=900, interval=20):
            job.line("host is back online")
            try:
                _, out, _ = h.run(apt.REBOOT_CHECK)
                if out.strip():
                    job.reboot_required = True
                    job.line(f"still reboot-required: {out.strip()}")
                else:
                    job.line("reboot-required flag cleared")
            except Exception as exc:  # noqa: BLE001
                job.line(f"post-reboot check failed: {exc}")
        else:
            job.line("host did not come back within 15 minutes — check it manually")

    # -- dashboard / host pages ----------------------------------------------------

    @app.route("/")
    def dashboard():
        active = {name: mgr.active_for_host(name) for name in store.hosts}
        return render_template(
            "dashboard.html",
            hosts=store.all(),
            states=states,
            active=active,
            now=time.time(),
        )

    @app.route("/h/<name>")
    def host_page(name):
        h = get_host(name)
        return render_template(
            "host.html",
            host=h,
            state=states[name],
            active=mgr.active_for_host(name),
            history=hist.recent(name, limit=30),
            now=time.time(),
        )

    # -- host management ------------------------------------------------------------

    @app.route("/hosts")
    def hosts_page():
        return render_template(
            "hosts.html",
            hosts=store.all(),
            msg=request.args.get("msg"),
        )

    @app.route("/hosts/new")
    def hosts_new():
        return render_template("host_form.html", host=None, errors={}, form={})

    @app.route("/hosts", methods=["POST"])
    def hosts_create():
        f = request.form
        host, errors = parse_host_form(f)
        if host is None:
            return render_template("host_form.html", host=None, errors=errors, form=f), 400
        try:
            store.add(host)
        except ValueError as exc:
            return render_template(
                "host_form.html", host=None, errors={"name": str(exc)}, form=f
            ), 400
        states[host.name] = HostState()
        return redirect(url_for("hosts_page", msg=f"added {host.name}"))

    @app.route("/hosts/<name>/edit")
    def hosts_edit(name):
        h = get_host(name)
        return render_template("host_edit.html", host=h, errors={}, form={})

    @app.route("/hosts/<name>", methods=["POST"])
    def hosts_update(name):
        existing = get_host(name)
        host, errors = parse_host_form(request.form, existing=existing)
        if host is None:
            return render_template(
                "host_form.html", host=existing, errors=errors, form=request.form
            ), 400
        if host.name != name:
            return render_template(
                "host_form.html",
                host=existing,
                errors={"name": "name is immutable — remove and re-add to rename"},
                form=request.form,
            ), 400
        store.update(name, host)
        states.setdefault(name, HostState())
        return redirect(url_for("hosts_page", msg=f"updated {name}"))

    @app.route("/hosts/<name>/delete", methods=["POST"])
    def hosts_delete(name):
        get_host(name)
        if mgr.active_for_host(name):
            abort(409, "a job is running on this host")
        store.remove(name)
        states.pop(name, None)
        return redirect(url_for("hosts_page", msg=f"removed {name}"))

    # -- check / upgrade / reboot ------------------------------------------------------

    @app.route("/h/<name>/check", methods=["POST"])
    def host_check(name):
        h = get_host(name)
        if mgr.active_for_host(h.name):
            abort(409, "a job is already running on this host")
        job = mgr.submit(h.name, "check", job_check, host_obj=h)
        return jsonify(job=job.to_dict())

    @app.route("/h/<name>/upgrade", methods=["POST"])
    def host_upgrade(name):
        h = get_host(name)
        data = request.get_json(silent=True) or {}
        pkgs = data.get("packages") or []
        if not data.get("all") and not pkgs:
            abort(400, "no packages selected")
        if mgr.active_for_host(h.name):
            abort(409, "a job is already running on this host")
        job = mgr.submit(h.name, "upgrade", job_upgrade, host_obj=h, packages=pkgs)
        return jsonify(job=job.to_dict())

    @app.route("/h/<name>/reboot", methods=["POST"])
    def host_reboot(name):
        h = get_host(name)
        if mgr.active_for_host(h.name):
            abort(409, "a job is already running on this host")
        job = mgr.submit(h.name, "reboot", job_reboot, host_obj=h)
        return jsonify(job=job.to_dict())

    @app.route("/api/check-all", methods=["POST"])
    def check_all():
        submitted = []
        for h in store.all():
            if not mgr.active_for_host(h.name):
                job = mgr.submit(h.name, "check", job_check, host_obj=h)
                submitted.append(job.to_dict())
        return jsonify(jobs=submitted)

    @app.route("/api/host/<name>/active")
    def host_active(name):
        get_host(name)
        job = mgr.active_for_host(name)
        return jsonify(job=job.to_dict() if job else None)

    @app.route("/api/jobs/<jid>")
    def job_api(jid):
        job = mgr.jobs.get(jid)
        if job is None:
            abort(404)
        return jsonify(job=job.to_dict())

    @app.route("/job/<jid>")
    def job_page(jid):
        job = mgr.jobs.get(jid)
        if job is None:
            abort(404)
        return render_template("job.html", job=job)

    # -- ssh keys ------------------------------------------------------------------

    @app.route("/keys")
    def keys_page():
        return render_template(
            "keys.html",
            hosts=store.all(),
            keyinfo=km.info(),
            msg=request.args.get("msg"),
        )

    @app.route("/keys/generate", methods=["POST"])
    def keys_generate():
        force = request.form.get("force") == "1"
        result = km.generate(force=force)
        msg = "key generated" if result.get("generated") else "key already existed"
        return redirect(url_for("keys_page", msg=msg))

    @app.route("/api/host/<name>/ssh-test", methods=["POST"])
    def host_ssh_test(name):
        h = get_host(name)
        sh = ssh.SSHHost(h)
        try:
            rc, out, err = sh.run("echo updata-ok; uname -n", timeout=20)
            return jsonify(
                ok=(rc == 0 and "updata-ok" in out),
                detail=(out.strip() or err.strip())[:300],
                rc=rc,
            )
        except Exception as exc:  # noqa: BLE001
            return jsonify(ok=False, detail=f"{type(exc).__name__}: {exc}", rc=None)

    # -- template helpers -------------------------------------------------------------

    @app.template_filter("reltime")
    def reltime(ts):
        if not ts:
            return "never"
        delta = max(0, time.time() - ts)
        if delta < 60:
            return "just now"
        if delta < 3600:
            return f"{int(delta // 60)}m ago"
        if delta < 86400:
            return f"{int(delta // 3600)}h ago"
        return f"{int(delta // 86400)}d ago"

    @app.template_filter("dt")
    def dt(ts):
        if not ts:
            return "—"
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))

    return app