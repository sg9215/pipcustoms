"""Rule-level behavior tests: every rule family fires where it must."""

from pipcustoms import engine
from pipcustoms.rules import REGISTRY, SEVERITIES


def by_rule(report):
    out = {}
    for f in report["findings"]:
        out.setdefault(f["rule"], []).append(f)
    return out


def inspect_pair(tmp_path, old, new, old_name="old.txt", new_name="new.txt"):
    from conftest import write
    o = write(tmp_path, old_name, old)
    n = write(tmp_path, new_name, new)
    return engine.inspect(o, n)


def test_registry_counts_and_uniqueness():
    ids = [r[0] for r in REGISTRY]
    assert len(ids) == len(set(ids))
    assert len(REGISTRY) == 42
    for rid, sev, scope, _summary in REGISTRY:
        assert sev in SEVERITIES
        assert scope in ("line", "diff", "diff+audit", "audit")


def test_clean_patch_bump_is_clear(tmp_path):
    report = inspect_pair(tmp_path,
                          "requests==2.31.0\nclick==8.1.7\n",
                          "requests==2.31.0\nclick==8.1.8\n")
    assert report["verdict"] == "CLEAR"
    assert report["exit_code"] == 0
    rules = by_rule(report)
    assert "BUMP" in rules
    assert not rules.get("DOWNGRADE")


def test_downgrade_and_major(tmp_path):
    report = inspect_pair(tmp_path,
                          "requests==2.31.0\nnumpy==1.26.4\n",
                          "requests==2.30.0\nnumpy==2.1.0\n")
    rules = by_rule(report)
    assert rules["DOWNGRADE"][0]["message"].startswith("'requests'")
    assert rules["MAJOR-BUMP"][0]["message"].startswith("'numpy'")
    assert report["verdict"] == "FLAGGED"
    assert report["exit_code"] == 1


def test_pin_removed_and_added(tmp_path):
    report = inspect_pair(tmp_path,
                          "flask==3.0.0\nflask2>=3.0\n",
                          "flask>=3.0.0\nflask2==3.1\n")
    rules = by_rule(report)
    assert "PIN-REMOVED" in rules   # flask: exact -> floating
    assert "PIN-ADDED" in rules     # flask2: floating -> exact


def test_added_pinned_is_info(tmp_path):
    report = inspect_pair(tmp_path, "a==1.0\n", "a==1.0\nrequests==2.31.0\n")
    assert "ADDED" in by_rule(report)


def test_added_unpinned_warn(tmp_path):
    report = inspect_pair(tmp_path, "a==1.0\n", "a==1.0\nb>=2.0\n")
    assert "ADDED-UNPINNED" in by_rule(report)


def test_added_vcs_and_url_block(tmp_path):
    report = inspect_pair(tmp_path, "a==1.0\n",
                          "a==1.0\npkg @ git+https://x/y#egg=pkg\n"
                          "whl @ https://x/w-1.whl\n")
    rules = by_rule(report)
    assert rules["ADDED-VCS"][0]["severity"] == "block"
    assert rules["ADDED-URL"][0]["severity"] == "block"
    assert report["verdict"] == "DENIED"


def test_added_local_warn(tmp_path):
    report = inspect_pair(tmp_path, "a==1.0\n", "a==1.0\npkg @ file:///x/p-1.whl\n")
    assert "ADDED-LOCAL" in by_rule(report)


def test_removed_is_info(tmp_path):
    report = inspect_pair(tmp_path, "a==1.0\nb==2.0\n", "a==1.0\n")
    rules = by_rule(report)
    assert rules["REMOVED"][0]["severity"] == "info"
    assert report["verdict"] == "CLEAR"


def test_pin_changed_unorderable(tmp_path):
    # both exactly pinned, but versions outside the PEP 440 subset
    report = inspect_pair(tmp_path, "a==1.2.3-1\n", "a==1.2.3-2\n")
    assert "PIN-CHANGED" in by_rule(report)
    assert report["verdict"] == "CLEAR"  # neutral info only


def test_spec_changed_info(tmp_path):
    report = inspect_pair(tmp_path, "a>=1.0\n", "a>=1.5,<2\n")
    assert "SPEC-CHANGED" in by_rule(report)


def test_hash_changed(tmp_path):
    report = inspect_pair(
        tmp_path,
        "a==1.0 --hash=sha256:aaa\n",
        "a==1.0 --hash=sha256:bbb\n")
    assert "HASH-CHANGED" in by_rule(report)


def test_ref_changed_and_dropped(tmp_path):
    report = inspect_pair(
        tmp_path,
        "pkg @ git+https://old/x#egg=pkg\n",
        "pkg @ git+https://new/x#egg=pkg\n")
    assert "REF-CHANGED" in by_rule(report)
    report = inspect_pair(tmp_path, "pkg @ https://old/x.whl\n", "pkg==1.0\n")
    assert "REF-DROPPED" in by_rule(report)


def test_metadata_changed(tmp_path):
    report = inspect_pair(tmp_path,
                          "a[socks]==1.0\n",
                          "a[socks,security]==1.0\n")
    assert "METADATA-CHANGED" in by_rule(report)


def test_index_change_blocks(tmp_path):
    report = inspect_pair(
        tmp_path,
        "a==1.0\n",
        "a==1.0\n--index-url https://evil.example/simple\n")
    rules = by_rule(report)
    assert rules["INDEX-CHANGE"][0]["severity"] == "block"
    assert report["verdict"] == "DENIED"
    assert report["exit_code"] == 2


def test_trusted_host_blocks(tmp_path):
    report = inspect_pair(tmp_path, "a==1.0\n",
                          "a==1.0\n--trusted-host evil.example\n")
    assert report["verdict"] == "DENIED"


def test_unknown_option_blocks(tmp_path):
    report = inspect_pair(tmp_path, "a==1.0\n", "a==1.0\n--upload-pack x\n")
    assert report["verdict"] == "DENIED"
    assert "OPTION-UNKNOWN" in by_rule(report)


def test_hashes_dropped_warns(tmp_path):
    report = inspect_pair(
        tmp_path,
        "--require-hashes\na==1.0 --hash=sha256:aaa\n",
        "a==1.0 --hash=sha256:aaa\n")
    assert "HASHES-DROPPED" in by_rule(report)


def test_include_added_info(tmp_path):
    report = inspect_pair(tmp_path, "a==1.0\n",
                          "a==1.0\n-r requirements-extra.txt\n")
    assert "INCLUDE-ADDED" in by_rule(report)


def test_option_dropped_info(tmp_path):
    report = inspect_pair(
        tmp_path,
        "--only-binary :all:\na==1.0\n",
        "a==1.0\n")
    assert "OPTION-DROPPED" in by_rule(report)


def test_find_links_warn(tmp_path):
    report = inspect_pair(tmp_path, "a==1.0\n",
                          "a==1.0\n--find-links https://x/wheels\n")
    assert "FIND-LINKS" in by_rule(report)


def test_duplicates(tmp_path):
    report = inspect_pair(tmp_path,
                          "a==1.0\n",
                          "a==1.0\nA==2.0\n")
    rules = by_rule(report)
    assert "DUPLICATE" in rules          # 'a' and 'A' normalize identically
    assert report["verdict"] == "FLAGGED"


def test_audit_unpinned(tmp_path):
    from conftest import write
    p = write(tmp_path, "req.txt", "requests\nflask>=3.0\nnumpy==1.26.4\n")
    report = engine.audit(p)
    rules = by_rule(report)
    assert len(rules["UNPINNED"]) == 2
    assert report["verdict"] == "FLAGGED"


def test_audit_vcs_url_local_editable(tmp_path):
    from conftest import write
    p = write(tmp_path, "req.txt",
              "pkg @ git+https://x/y#egg=pkg\nwhl @ https://x/w.whl\n"
              "loc @ file:///x/l.whl\n")
    report = engine.audit(p)
    rules = by_rule(report)
    assert "VCS-REF" in rules and "URL-REF" in rules and "LOCAL-PATH" in rules
    assert report["verdict"] == "FLAGGED"  # audit mode never blocks a warn-only set


def test_audit_vcs_ref_severity_is_warn(tmp_path):
    from conftest import write
    p = write(tmp_path, "req.txt", "pkg @ git+https://x/y#egg=pkg\n")
    report = engine.audit(p)
    rules = by_rule(report)
    assert rules["VCS-REF"][0]["severity"] == "warn"
    assert report["verdict"] == "FLAGGED"


def test_audit_normalization_info(tmp_path):
    from conftest import write
    p = write(tmp_path, "req.txt", "Foo_Bar==1.0\n")
    report = engine.audit(p)
    assert "NAME-NOT-NORMALIZED" in by_rule(report)


def test_audit_hash_gap(tmp_path):
    from conftest import write
    p = write(tmp_path, "req.txt",
              "--require-hashes\na==1.0 --hash=sha256:x\nb==2.0\n")
    report = engine.audit(p)
    assert "HASH-GAP" in by_rule(report)


def test_audit_empty_info(tmp_path):
    from conftest import write
    p = write(tmp_path, "req.txt", "# nothing here\n")
    report = engine.audit(p)
    assert "EMPTY" in by_rule(report)
    assert report["verdict"] == "CLEAR"


def test_audit_unparsed(tmp_path):
    from conftest import write
    p = write(tmp_path, "req.txt", "not a requirement\n")
    report = engine.audit(p)
    assert "UNPARSED" in by_rule(report)


def test_same_file_content_is_clear(tmp_path):
    report = inspect_pair(tmp_path, "a==1.0\nb==2.0\n", "a==1.0\nb==2.0\n")
    assert report["verdict"] == "CLEAR"
    assert report["counts"]["total"] == 0


def test_pyproject_diff(tmp_path):
    from conftest import write
    o = write(tmp_path, "old.toml",
              '[project]\ndependencies = ["requests==2.31.0"]\n')
    n = write(tmp_path, "new.toml",
              '[project]\ndependencies = ["requests==2.31.0", "httpx==0.27.0"]\n')
    report = engine.inspect(o, n)
    rules = by_rule(report)
    assert "ADDED" in rules
    assert rules["ADDED"][0]["message"].startswith("'httpx'")


def test_format_auto_detects_toml(tmp_path):
    from conftest import write
    p = write(tmp_path, "proj.toml",
              '[project]\ndependencies = ["requests==2.0"]\n')
    report = engine.audit(p)
    assert report["inputs"][0]["format"] == "pyproject"


def test_evidence_excerpts_capped(tmp_path):
    long_name = "a" * 400
    report = inspect_pair(tmp_path, "b==1.0\n", "b==1.0\n%s==1.0\n" % long_name)
    f = by_rule(report)["ADDED"][0]
    assert all(len(ev["excerpt"]) <= 160 for ev in f["evidence"])
