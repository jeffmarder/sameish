import os
import shutil
import stat

import pytest

from sameish.transport import TransportError, run_remote, valid_host


def fake_ssh(tmp_path, shell="sh"):
    """Stands in for ssh: skips options, then runs the remote command with a login-style shell."""
    script = tmp_path / "ssh"
    script.write_text(
        "#!/bin/sh\n"
        'while [ "$1" != "--" ]; do shift; done\n'
        "shift; shift\n"  # "--" and the host
        f'exec {shell} -c "$1"\n'
    )
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return str(script)


@pytest.mark.parametrize("shell", ["sh", "bash", "zsh", "fish"])
def test_payload_runs_and_cleans_up(tmp_path, monkeypatch, shell):
    if shutil.which(shell) is None:
        pytest.skip(f"{shell} not installed")
    tmpdir = tmp_path / "remote-tmp"
    tmpdir.mkdir()
    monkeypatch.setenv("TMPDIR", str(tmpdir))
    out = run_remote("peer", ["--version"], ssh=fake_ssh(tmp_path, shell))
    assert out.decode().startswith("sameish ")
    assert os.listdir(tmpdir) == []  # temporary payload removed


def test_remote_failure_reported(tmp_path):
    with pytest.raises(TransportError, match="exit 2"):
        run_remote("peer", ["no-such-command"], ssh=fake_ssh(tmp_path))


def test_ssh_connection_failure(tmp_path):
    script = tmp_path / "ssh"
    script.write_text("#!/bin/sh\necho 'ssh: Could not resolve hostname peer' >&2\nexit 255\n")
    script.chmod(0o755)
    with pytest.raises(TransportError, match="Could not resolve"):
        run_remote("peer", ["--version"], ssh=str(script))


def test_host_validation():
    assert valid_host("fedora")
    assert valid_host("jsm@desktop.lan")
    assert not valid_host("-oProxyCommand=touch /tmp/x")
    assert not valid_host("host; rm -rf ~")
    assert not valid_host("")
    with pytest.raises(TransportError):
        run_remote("-oProxyCommand=x", ["--version"])


def test_helper_request_travels_inside_the_archive(tmp_path, monkeypatch):
    import json
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / ".config").mkdir()
    (tmp_path / ".config" / "app.conf").write_text("a=1\n")
    request = {"op": "read_raw", "ids": ["~/.config/app.conf", "~/.ssh"]}
    out = json.loads(run_remote("peer", ["_machine"], ssh=fake_ssh(tmp_path), payload=json.dumps(request).encode()))
    files = out["result"]["~/.config/app.conf"]["files"]
    assert files[""]["fp"].startswith("sha256:")
    assert out["result"]["~/.ssh"]["kind"] == "error"  # excluded, never read
