"""Tests for the PEP 440 comparison subset."""

import pytest

from pipcustoms.pep440 import bump_kind, order, parse_version


CASES_PARSE = [
    ("1.2.3", dict(epoch=0, release=(1, 2, 3))),
    ("v2.0", dict(epoch=0, release=(2, 0))),
    ("1!2.0", dict(epoch=1, release=(2, 0))),
    ("1.0a1", dict(epoch=0, release=(1, 0), pre=(0, 1))),
    ("1.0rc2", dict(epoch=0, release=(1, 0), pre=(2, 2))),
    ("1.0c1", dict(epoch=0, release=(1, 0), pre=(2, 1))),  # legacy alias
    ("1.0alpha3", dict(epoch=0, release=(1, 0), pre=(0, 3))),
    ("1.0beta1", dict(epoch=0, release=(1, 0), pre=(1, 1))),
    ("1.0.post1", dict(epoch=0, release=(1, 0), post=1)),
    ("1.0.dev5", dict(epoch=0, release=(1, 0), dev=5)),
    ("1.0a1.dev1", dict(epoch=0, release=(1, 0), pre=(0, 1), dev=1)),
    ("2.1.0+local.7", dict(epoch=0, release=(2, 1, 0))),
]

CASES_INVALID = [
    "",
    None,
    "abc",
    "1.2.3.4.5*",
    "1.2.*",          # wildcard: unorderable by contract
    "1.2.3-1",        # dash syntax not in the subset
    "1..2",
    "1.2.3 .post1",
    "1.2.3+local bad",
    "==1.2.3",
]

ORDER_CASES = [
    ("1.0.dev1", "1.0a1", -1),
    ("1.0a1.dev1", "1.0a1", -1),
    ("1.0a1", "1.0b1", -1),
    ("1.0b1", "1.0rc1", -1),
    ("1.0rc1", "1.0", -1),
    ("1.0", "1.0.post1", -1),
    ("1.0.post1.dev1", "1.0.post1", -1),
    ("1.0", "1.0.0", 0),
    ("1.0", "1.0.1", -1),
    ("1.9.9", "1.10.0", -1),
    ("2.0", "10.0", -1),
    ("1!0.5", "2.0", 1),   # epoch wins over everything
    ("1.26.4", "2.1.0", -1),
    ("2.31.0", "2.30.0", 1),
]

BUMP_CASES = [
    ("2.0.0", "3.0.0", "major"),
    ("1.26.4", "2.1.0", "major"),
    ("1!1.0", "2.0.0", "major"),  # epoch change is major
    ("2.9.0", "2.10.0", "minor"),
    ("2.3.1", "2.3.2", "patch"),
    ("1.0", "1.0.0", "prerelease"),  # equal release -> prerelease slot
    ("1.0rc1", "1.0", "prerelease"),
    ("abc", "1.0", None),
    ("1.0", "1.2.*", None),
]


@pytest.mark.parametrize("text,expected", CASES_PARSE)
def test_parse(text, expected):
    got = parse_version(text)
    assert got is not None
    for key, value in expected.items():
        assert got[key] == value, key


@pytest.mark.parametrize("text", CASES_INVALID)
def test_invalid(text):
    assert parse_version(text) is None


@pytest.mark.parametrize("a,b,expected", ORDER_CASES)
def test_order(a, b, expected):
    assert order(parse_version(a), parse_version(b)) == expected


def test_order_unorderable():
    assert order(None, parse_version("1.0")) is None
    assert order(parse_version("1.0"), None) is None
    assert order(parse_version("abc"), parse_version("1.0")) is None


@pytest.mark.parametrize("a,b,expected", BUMP_CASES)
def test_bump_kind(a, b, expected):
    assert bump_kind(parse_version(a), parse_version(b)) == expected


def test_local_version_ignored_for_ordering():
    assert order(parse_version("1.0+abc"), parse_version("1.0+def")) == 0


def test_wildcard_is_unorderable():
    assert parse_version("1.2.*") is None


def test_dev_before_pre_before_final():
    seq = ["1.0.dev1", "1.0a1", "1.0a2", "1.0b1", "1.0rc1", "1.0", "1.0.post1"]
    versions = [parse_version(s) for s in seq]
    for a, b in zip(versions, versions[1:]):
        assert order(a, b) == -1
