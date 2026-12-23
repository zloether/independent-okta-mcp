"""Fixtures any test may ask for. None is autouse: `tests/live` runs the real loaders."""

import pytest

from okta_mcp.registry.loader import Registry, load_registry
from okta_mcp.registry.spec import SpecIndex, load_spec


@pytest.fixture(scope="session")
def loaded() -> tuple[SpecIndex, Registry]:
    spec = load_spec()
    return spec, load_registry(spec)


@pytest.fixture
def load_once(loaded: tuple[SpecIndex, Registry], monkeypatch: pytest.MonkeyPatch) -> None:
    """Every runtime the test builds gets the one spec and registry: they take a second to load.
    For a whole module: `pytestmark = pytest.mark.usefixtures("load_once")`."""
    monkeypatch.setattr("okta_mcp.server.load_spec", lambda: loaded[0])
    monkeypatch.setattr("okta_mcp.server.load_registry", lambda spec: loaded[1])
