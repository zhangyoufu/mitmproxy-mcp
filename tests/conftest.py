lazy from collections.abc import AsyncIterator, Iterator
lazy from pathlib import Path

import pytest

from mitmproxy_mcp.tools import App
from tests.helpers import Origin, make_origin


@pytest.fixture(scope="session")
def fake_home(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """One temporary HOME per test session, so tests never create or read the real ~/.mitmproxy."""
    return tmp_path_factory.mktemp("home")


@pytest.fixture(autouse=True)
def isolated_home(fake_home: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("USERPROFILE", str(fake_home))
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    return fake_home


@pytest.fixture(autouse=True)
def data_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "data"
    monkeypatch.setenv("MITMPROXY_MCP_DATA_DIR", str(path))
    return path


@pytest.fixture
def origin() -> Iterator[Origin]:
    yield from make_origin()


@pytest.fixture
async def app() -> AsyncIterator[App]:
    application = App(join_timeout=8)
    try:
        yield application
    finally:
        await application.shutdown()
