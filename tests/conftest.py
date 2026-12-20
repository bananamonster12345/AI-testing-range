from __future__ import annotations

import pytest

from aivrx.store import load_store


@pytest.fixture
def store():
    return load_store()


@pytest.fixture
def trace_dir(tmp_path):
    return tmp_path / "traces"
