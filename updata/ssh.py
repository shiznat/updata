"""Paramiko SSH wrapper: one-shot run + line-streamed run, with sudo support.

A host flagged `self` — the machine updata runs on — executes locally via
subprocess instead of SSH, so the runner needs no loopback SSH setup.
"""

import os
import re
import subprocess
import threading
import time
from pathlib import Path

import paramiko

# a leading VAR=val env assignment (e.g. DEBIAN_FRONTEND) that must be hoisted
# in front of sudo — the wrap has no sh -c, and sudo's env_keep preserves it
_ENV_ASSIGN_RE = re.compile(r"^((?:[A-Za-z_]\w*=\S*\s+)+)")


def _expand(path: str | None) -> str | None:
    return os.path.expanduser(path) if path else None


class SSHHost:
    def __init__(self, host):
        self.host = host
        # the runner's own machine executes locally — no SSH loop
        self.local = bool(getattr(host, "self", False))

    # -- connection ---------------------------------------------------------

    def _connect(self) -> paramiko.SSHClient:
        h = self.host
        client = paramiko.SSHClient()
        # pin host keys: trust-on-first-use, then reject any change (a
        # changed key means the host was replaced or something is
        # impersonating it on the LAN)
        kh = Path(os.environ.get("UPDATA_DATA") or
                  Path(__file__).resolve().parent.parent / "data") / "known_hosts"
        if kh.exists():
            try:
                client.load_host_keys(str(kh))
                if h.host in client.get_host_keys().keys():
                    client.set_missing_host_key_policy(paramiko.RejectPolicy())
                    return self._connect_with(client, h, kh)
            except Exception:  # noqa: BLE001 - unreadable file: fall back to TOFU
                pass
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        return self._connect_with(client, h, kh)

    def _connect_with(self, client, h, kh) -> paramiko.SSHClient:
        kwargs = dict(
            hostname=h.host,
            port=h.port,
            username=h.user,
            timeout=15,
            banner_timeout=20,
            auth_timeout=20,
        )
        if h.key_file:
            kwargs["key_filename"] = _expand(h.key_file)
        if h.password:
            kwargs["password"] = h.password
        client.connect(**kwargs)
        # first connect for this host: persist the key so the next
        # connection can enforce it
        try:
            kh.parent.mkdir(parents=True, exist_ok=True)
            client.save_host_keys(str(kh))
        except Exception:  # noqa: BLE001 - best effort; next connect retries
            pass
        return client

    def wrap(self, cmd: str, sudo: bool | None = None) -> tuple[str, str | None]:
        """Wrap a command for sudo when configured.

        Returns ``(command, stdin_data)`` — ``stdin_data`` carries the sudo
        password when one is configured, so it never rides the command
        line (which the target's ``ps`` shows for the whole command).

        sudo=None follows the host's flag (legacy behaviour: every command
        wrapped); True forces the wrap; False forces bare — the least-privilege
        update-user mode runs reads bare and tags only the root operations.

        The wrap is ``sudo -n <cmd>`` with no ``sh -c``: a tight sudoers alias
        permits apt-get/apt/reboot directly, not ``sh``. A leading ``VAR=val``
        env assignment (e.g. DEBIAN_FRONTEND) is a shell feature, so it is
        hoisted in front of ``sudo`` — the remote shell applies it and the
        sudoers ``env_keep`` preserves it for the command.
        """
        h = self.host
        if sudo is None:
            sudo = h.sudo
        if not sudo:
            return cmd, None
        m = _ENV_ASSIGN_RE.match(cmd)
        env = m.group(1) if m else ""
        if m:
            cmd = cmd[m.end():]
        if h.sudo_password:
            # password fed over the channel's stdin into a 0600 temp file —
            # never the command line, which the target's ps shows. The trap
            # covers every exit path (failed sudo, killed session, interrupt)
            # so no stray temp file is left behind.
            return (f"_f=$(mktemp); "
                    f"trap 'rm -f \"$_f\" 2>/dev/null' EXIT HUP INT TERM; "
                    f"cat > \"$_f\"; "
                    f"{env}sudo -S -p '' {cmd} < \"$_f\"",
                    h.sudo_password + "\n")
        return f"{env}sudo -n {cmd}", None

    # -- local execution (the self host) ---------------------------------------

    def _run_local(self, cmd: str, timeout: int, sudo: bool | None = None) -> tuple[int, str, str]:
        wrapped, stdin_pw = self.wrap(cmd, sudo)
        try:
            p = subprocess.run(wrapped, shell=True, capture_output=True,
                               text=True, timeout=timeout, input=stdin_pw)
            return p.returncode, p.stdout, p.stderr
        except subprocess.TimeoutExpired as exc:
            def _s(x):
                if x is None:
                    return ""
                return x.decode(errors="replace") if isinstance(x, bytes) else x
            return 124, _s(exc.output), _s(exc.stderr) or f"timeout after {timeout}s"

    def _stream_local(self, cmd: str, on_line, idle_timeout: int = 3600,
                      sudo: bool | None = None) -> int:
        wrapped, stdin_pw = self.wrap(cmd, sudo)
        p = subprocess.Popen(wrapped, shell=True,
                             stdin=subprocess.PIPE if stdin_pw is not None
                             else None,
                             stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True, bufsize=1)
        if stdin_pw is not None and p.stdin is not None:
            p.stdin.write(stdin_pw)
            p.stdin.close()
        done = threading.Event()

        def _reader() -> None:
            if p.stdout is not None:
                for line in p.stdout:
                    on_line(line.rstrip("\n"))
            done.set()

        threading.Thread(target=_reader, daemon=True).start()
        if not done.wait(timeout=idle_timeout):
            # hung command (e.g. waiting on a prompt): kill it rather
            # than block the job thread forever
            p.kill()
            done.wait(1)
            return 124
        return p.wait()

    # -- execution ------------------------------------------------------------

    def run(self, cmd: str, timeout: int = 300, sudo: bool | None = None) -> tuple[int, str, str]:
        """Run a command to completion. Returns (rc, stdout, stderr)."""
        if self.local:
            return self._run_local(cmd, timeout, sudo)
        client = self._connect()
        try:
            wrapped, stdin_pw = self.wrap(cmd, sudo)
            chan_in, stdout, stderr = client.exec_command(wrapped,
                                                          timeout=timeout)
            if stdin_pw is not None:
                chan_in.write(stdin_pw)
                chan_in.channel.shutdown_write()
            out = stdout.read().decode(errors="replace")
            err = stderr.read().decode(errors="replace")
            rc = stdout.channel.recv_exit_status()
            return rc, out, err
        finally:
            client.close()

    def stream(self, cmd: str, on_line, idle_timeout: int = 3600, sudo: bool | None = None) -> int:
        """Run a command, emitting each output line via on_line(str).

        Returns the exit status. Used for apt-get update / upgrade so the
        UI can tail progress live.
        """
        if self.local:
            return self._stream_local(cmd, on_line, idle_timeout, sudo)
        client = self._connect()
        try:
            wrapped, stdin_pw = self.wrap(cmd, sudo)
            chan_in, stdout, stderr = client.exec_command(wrapped)
            if stdin_pw is not None:
                chan_in.write(stdin_pw)
                chan_in.channel.shutdown_write()
            stdout.channel.settimeout(idle_timeout)
            stderr.channel.settimeout(idle_timeout)
            buf_out = ""
            buf_err = ""
            while True:
                if stdout.channel.recv_ready():
                    buf_out += stdout.channel.recv(4096).decode(errors="replace")
                    while "\n" in buf_out:
                        line, buf_out = buf_out.split("\n", 1)
                        on_line(line)
                if stderr.channel.recv_ready():
                    buf_err += stderr.channel.recv(4096).decode(errors="replace")
                    while "\n" in buf_err:
                        line, buf_err = buf_err.split("\n", 1)
                        on_line(line)
                if (
                    stdout.channel.exit_status_ready()
                    and not stdout.channel.recv_ready()
                    and not stderr.channel.recv_ready()
                ):
                    break
                time.sleep(0.05)
            # drain tails
            if stdout.channel.recv_ready():
                on_line((buf_out + stdout.channel.recv(4096).decode(errors="replace")).rstrip("\n"))
            rc = stdout.channel.recv_exit_status()
            return rc
        finally:
            client.close()

    def wait_online(self, timeout: int = 900, interval: int = 20) -> bool:
        """Poll until SSH accepts a connection again (after a reboot).

        Returns True if the host came back within `timeout` seconds.
        """
        if self.local:
            # this process is alive, so the machine is up — a self-reboot is
            # proven from the boot-id marker at startup instead
            time.sleep(min(interval, 30))
            return True
        deadline = time.time() + timeout
        # grace period — the host may still be finishing its reboot
        time.sleep(min(interval, 30))
        while time.time() < deadline:
            try:
                client = self._connect()
                client.close()
                return True
            except Exception:  # noqa: BLE001
                if time.time() >= deadline:
                    break
                time.sleep(interval)
        return False