"""Shared pytest fixtures for pipcustoms tests."""

import os

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLES = os.path.join(REPO, "examples")


def write(tmp_path, name, text, binary=False):
    """Write a fixture file and return its path as a string."""
    p = tmp_path / name
    if binary:
        p.write_bytes(text if isinstance(text, bytes) else text.encode("utf-8"))
    else:
        p.write_text(text, encoding="utf-8")
    return str(p)


@pytest.fixture
def examples_dir():
    return EXAMPLES
