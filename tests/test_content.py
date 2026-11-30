from pathlib import Path

import pytest

from sameish.content import (
    REDACTED, ContentError, compare_file, compare_setting, is_state_key, parse_keys, read_setting, redact,
    side_by_side,
)


def test_redaction():
    text = (
        "user=alice\npassword = hunter2\napi_key: abc123\n"
        '{"token": "xyz", "theme": "dark"}\n'
        "url=https://bob:s3cret@example.com/x\n"
        "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n"
        "Authorization=\n"
    )
    out = redact(text)
    for secret in ("hunter2", "abc123", "xyz", "s3cret", "AAAA"):
        assert secret not in out
    assert "user=alice" in out and '"theme": "dark"' in out
    assert f"password = {REDACTED}" in out
    assert "Authorization=\n" in out  # empty values stay empty


def test_parse_keys_formats():
    assert parse_keys("kdeglobals", "[General]\nColorScheme=BreezeDark\n[KDE]\nAnimationDurationFactor=0.5\n") == {
        "[General] ColorScheme": "BreezeDark", "[KDE] AnimationDurationFactor": "0.5"}
    assert parse_keys("htoprc", "# htop\nfields=0 48 17\ntree_view=1\n") == {"fields": "0 48 17", "tree_view": "1"}
    assert parse_keys("settings.json", '{"editor": {"fontSize": 14}, "ui": "dark"}') == {
        "editor.fontSize": "14", "ui": "dark"}
    assert parse_keys("config.toml", 'theme = "x"\n[editor]\nline-number = "relative"\n') == {
        "theme": "x", "editor.line-number": "relative"}
    assert parse_keys(".zshrc", "export PATH=$HOME/bin:$PATH\nalias ll='ls -l'\nsource ~/.x\nif true; then\nfi\n") is None


def test_state_keys():
    assert is_state_key("[MainWindow] Height 1080")
    assert is_state_key("[General] RecentFiles")
    assert is_state_key("window.zoomLevel") or is_state_key("[MainWindow] State")
    assert not is_state_key("[General] ColorScheme")
    assert not is_state_key("tree_view")
    assert is_state_key("htop_version")


def test_compare_file_by_keys_and_text():
    a = {"kind": "text", "text": "[General]\nColorScheme=Breeze\n[MainWindow]\nHeight 1080=900\n"}
    b = {"kind": "text", "text": "[General]\nColorScheme=BreezeDark\n[MainWindow]\nHeight 1080=1000\nFont=Inter\n"}
    r = compare_file("kdeglobals", a, b)
    assert r["kind"] == "keys"
    e = {x["key"]: x for x in r["entries"]}
    assert e["[General] ColorScheme"]["left"] == "Breeze" and not e["[General] ColorScheme"]["state"]
    assert e["[MainWindow] Height 1080"]["state"]
    assert e["[MainWindow] Font"]["status"] == "only-right"
    t = compare_file(".zshrc", {"kind": "text", "text": "a\nb\nc\n"}, {"kind": "text", "text": "a\nB\nc\nd\n"})
    assert t["kind"] == "text" and any(row["op"] == "replace" for row in t["rows"])
    assert compare_file("x", {"kind": "text", "text": "same"}, {"kind": "text", "text": "same"})["status"] == "same"


def test_side_by_side_collapses_context():
    a = "\n".join(str(i) for i in range(50))
    b = a.replace("25", "twenty-five")
    rows = side_by_side(a, b)
    assert any(r["op"] == "skip" for r in rows)
    assert [r for r in rows if r["op"] == "replace"] == [{"op": "replace", "l": "25", "r": "twenty-five", "ln": 26, "rn": 26}]


@pytest.fixture
def home(tmp_path: Path) -> Path:
    h = tmp_path / "home"
    (h / ".config" / "htop").mkdir(parents=True)
    (h / ".config" / "htop" / "htoprc").write_text("tree_view=1\npassword=nope\n")
    (h / ".config" / "htop" / "htop.log").write_text("noise")
    (h / ".config" / "htop" / "blob.bin").write_bytes(b"\0\1\2")
    (h / ".config" / "app" / "Default").mkdir(parents=True)
    (h / ".config" / "app" / "Default" / "Cookies").write_text("c")
    (h / ".ssh").mkdir()
    (h / ".ssh" / "id_ed25519").write_text("KEY")
    (h / ".gitconfig").write_text("[user]\nname = A\n")
    return h


def test_read_setting(home):
    r = read_setting("~/.config/htop", home)
    assert set(r["files"]) == {"htoprc", "blob.bin"}  # log excluded
    assert "nope" not in r["files"]["htoprc"]["text"]
    assert r["files"]["blob.bin"]["kind"] == "binary"
    assert read_setting("~/.gitconfig", home)["files"][""]["text"].startswith("[user]")
    assert read_setting("~/.config/missing", home)["exists"] is False


@pytest.mark.parametrize("ident", ["~/.ssh", "~/.ssh/id_ed25519", "~/../etc/passwd", "/etc/passwd",
                                   "~/.config/htop/../../.ssh", "~/.config/app", "~/.zsh_history"])
def test_read_setting_refuses(home, ident):
    (home / ".zsh_history").write_text("x")
    with pytest.raises(ContentError):
        read_setting(ident, home)


def test_compare_setting_skips_same_files(home):
    left = read_setting("~/.config/htop", home)
    right = {"files": dict(left["files"], htoprc={"kind": "text", "text": "tree_view=0\n"})}
    files = compare_setting(left, right)
    assert [f["name"] for f in files] == ["htoprc"]
