"""Flask app: dashboard, host detail, check/upgrade endpoints, job API."""

import time
from dataclasses import dataclass, field

from flask import Flask, abort, jsonify, render_template, request

from .backends import CheckResult, get_backend
from .hosts import Host, load_hosts
from . import jobs as jobs_mod


@dataclass
class HostState:
    items: list = field(default_factory=list)  # list[UpdateItem]
    info: dict = field(default_factory=dict)
    checked_at: float | None = None
    error: str | None = None


def create_app() -> Flask:
    app = Flask(__name__)
    hosts: dict[str, Host] = {h.name: h for h in load_hosts()}
    states: dict[str, HostState] = {name: HostState() for name in hosts}
    mgr = jobs_mod.JobManager()

    # -- helpers ---------------------------------------------------------------

    def get_host(name: str) -> Host:
        h = hosts.get(name)
        if h is None:
            abort(404, f"unknown host: {name}")
        return h

    def store_result(job, host: Host, result: CheckResult) -> None:
        st = states[host.name]
        st.items = result.items
        st.info = result.info
        st.error = result.error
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

    def job_upgrade(job) -> None:
        backend = get_backend(job.host_obj)
        backend.upgrade(job, job.packages)
        # refresh listing
        try:
            result = backend.check(job)
            store_result(job, job.host_obj, result)
            job.line(f"post-update: {len(result.items)} item(s) remaining")
        except Exception as exc:  # noqa: BLE001
            job.line(f"post-update refresh failed: {exc}")

    # -- routes --------------------------------------------------------------------

    @app.route("/")
    def dashboard():
        active = {name: mgr.active_for_host(name) for name in hosts}
        return render_template(
            "dashboard.html",
            hosts=list(hosts.values()),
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
            now=time.time(),
        )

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

    @app.route("/api/check-all", methods=["POST"])
    def check_all():
        submitted = []
        for h in hosts.values():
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

    return app