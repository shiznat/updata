"""Paramiko SSH wrapper: one-shot run + line-streamed run, with sudo support."""

import os
import shlex
import time

import paramiko


def _expand(path: str | None) -> str | None:
    return os.path.expanduser(path) if path else None


class SSHHost:
    def __init__(self, host):
        self.host = host

    # -- connection ---------------------------------------------------------

    def _connect(self) -> paramiko.SSHClient:
        h = self.host
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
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
        return client

    def wrap(self, cmd: str) -> str:
        """Wrap a command for sudo when configured."""
        h = self.host
        if not h.sudo:
            return cmd
        q = shlex.quote
        if h.sudo_password:
            wrapped = (
                f"printf '%s\\n' {q(h.sudo_password)}"
                f" | sudo -S -p '' sh -c {q(cmd)}"
            )
        return f"sudo -n sh -c {q(cmd)}"

    # -- execution ------------------------------------------------------------

    def run(self, cmd: str, timeout: int = 300) -> tuple[int, str, str]:
        """Run a command to completion. Returns (rc, stdout, stderr)."""
        client = self._connect()
        try:
            _, stdout, stderr = client.exec_command(self.wrap(cmd), timeout=timeout)
            out = stdout.read().decode(errors="replace")
            err = stderr.read().decode(errors="replace")
            rc = stdout.channel.recv_exit_status()
            return rc, out, err
        finally:
            client.close()

    def stream(self, cmd: str, on_line, idle_timeout: int = 3600) -> int:
        """Run a command, emitting each output line via on_line(str).

        Returns the exit status. Used for apt-get update / upgrade so the
        UI can tail progress live.
        """
        client = self._connect()
        try:
            _, stdout, stderr = client.exec_command(self.wrap(cmd))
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