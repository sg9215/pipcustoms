"""CLI end-to-end tests: exit-code contract, output modes, file guards."""

import json
import os
import subprocess
import sys

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable


def run(args, stdin_text=None):
    return subprocess.run(
        [PY, "-m", "pipcustoms"] + args,
        input=stdin_text, capture_output=True, text=True, cwd=REPO, timeout=60)


def test_version():
    r = run(["--version"])
    assert r.returncode == 0 and "1.0.0" in r.stdout


def test_no_command_is_usage_error():
    r = run([])
    assert r.returncode == 3
    assert "error" in r.stderr


def test_unknown_flag_is_usage_error_not_denied():
    # argparse's default exit code 2 must never collide with DENIED
    r = run(["inspect", "--bogus", "a", "b"])
    assert r.returncode == 3


def test_missing_file_is_error(tmp_path):
    r = run(["audit", str(tmp_path / "nope.txt")])
    assert r.returncode == 3


def test_inspect_exit_codes(examples_dir):
    clear = run(["inspect",
                 os.path.join(examples_dir, "clean-before.txt"),
                 os.path.join(examples_dir, "clean-after.txt")])
    assert clear.returncode == 0
    denied = run(["inspect",
                  os.path.join(examples_dir, "agent-edit-before.txt"),
                  os.path.join(examples_dir, "agent-edit-after.txt")])
    assert denied.returncode == 2
    assert "DENIED" in denied.stdout


def test_audit_exit_code_flagged(examples_dir):
    r = run(["audit", os.path.join(examples_dir, "audit-unpinned.txt")])
    assert r.returncode == 1
    assert "FLAGGED" in r.stdout


def test_json_output_valid_schema(examples_dir):
    r = run(["inspect", "--json",
             os.path.join(examples_dir, "clean-before.txt"),
             os.path.join(examples_dir, "clean-after.txt")])
    assert r.returncode == 0
    data = json.loads(r.stdout)
    assert data["tool"] == "pipcustoms"
    assert data["schema"] == "pipcustoms/v1"
    assert data["verdict"] == "CLEAR"
    for key in ("counts", "findings", "inputs", "limitations"):
        assert key in data


def test_stdin_input(examples_dir):
    with open(os.path.join(examples_dir, "audit-unpinned.txt")) as fh:
        text = fh.read()
    r = run(["audit", "-"], stdin_text=text)
    assert r.returncode == 1
    assert "(stdin)" in r.stdout


def test_report_file_written(examples_dir, tmp_path):
    out = tmp_path / "brief.md"
    r = run(["inspect", "--report", str(out),
             os.path.join(examples_dir, "agent-edit-before.txt"),
             os.path.join(examples_dir, "agent-edit-after.txt")])
    assert r.returncode == 2
    text = out.read_text(encoding="utf-8")
    assert "pipcustoms review brief" in text
    assert "DENIED" in text
    assert "INDEX-CHANGE" in text


def test_report_refuses_overwrite(examples_dir, tmp_path):
    out = tmp_path / "brief.md"
    out.write_text("existing")
    r = run(["inspect", "--report", str(out),
             os.path.join(examples_dir, "clean-before.txt"),
             os.path.join(examples_dir, "clean-after.txt")])
    assert r.returncode == 3
    assert out.read_text() == "existing"


def test_report_force_overwrite(examples_dir, tmp_path):
    out = tmp_path / "brief.md"
    out.write_text("existing")
    r = run(["inspect", "--report", str(out), "--force",
             os.path.join(examples_dir, "clean-before.txt"),
             os.path.join(examples_dir, "clean-after.txt")])
    assert r.returncode == 0
    assert "CLEAR" in out.read_text()


def test_report_refuses_input_path(examples_dir, tmp_path):
    src = tmp_path / "old.txt"
    src.write_text("a==1.0\n")
    dst = tmp_path / "new.txt"
    dst.write_text("a==1.0\nb==2.0\n")
    r = run(["inspect", "--report", str(src), str(src), str(dst)])
    assert r.returncode == 3
    assert src.read_text() == "a==1.0\n"


def test_report_missing_parent(tmp_path):
    r = run(["audit", "--report", str(tmp_path / "nodir" / "x.md"),
             os.path.join(REPO, "examples", "clean-before.txt")])
    assert r.returncode == 3


def test_rules_command():
    r = run(["rules"])
    assert r.returncode == 0
    # the count is the LAST line of stdout so pipe consumers see it
    assert r.stdout.strip().splitlines()[-1].strip() == "42 rules"
    assert "CONTROL-CHARS" in r.stdout


def test_rules_json():
    r = run(["rules", "--json"])
    data = json.loads(r.stdout)
    assert len(data["rules"]) == 42


def test_max_file_size(tmp_path):
    big = tmp_path / "big.txt"
    big.write_text("a==1.0\n" * 400000)
    r = run(["audit", "--max-file-size", "1024", str(big)])
    assert r.returncode == 3
    assert "limit" in r.stderr


def test_directory_as_input(tmp_path):
    r = run(["audit", str(tmp_path)])
    assert r.returncode == 3


@pytest.mark.skipif(sys.version_info < (3, 11), reason="tomllib on 3.11+")
def test_pyproject_invalid_toml_is_error(tmp_path):
    p = tmp_path / "broken.toml"
    p.write_text("[project\nbroken")
    r = run(["audit", str(p)])
    assert r.returncode == 3
    assert "TOML" in r.stderr
