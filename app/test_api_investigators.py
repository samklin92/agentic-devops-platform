import pytest

from app.api import investigators as module
from app.api.graph_session import graph_session, initialize_checkpoint_db, thread_config
from app.api.investigators import (
    SPECIALIST_NAMES,
    default_investigators,
    validate_investigators,
)
from app.state.graph_state import new_platform_state
from app.test_supervisor_graph import FakeInvestigator, crash_loop_finding, make_incident


def test_the_specialist_names_are_the_ones_in_the_state_model():
    assert SPECIALIST_NAMES == {"kubernetes", "observability", "security"}


def test_an_empty_mapping_is_refused():
    with pytest.raises(ValueError, match="At least one"):
        validate_investigators({})


def test_an_unknown_specialist_is_refused():
    with pytest.raises(ValueError, match="Unknown specialists"):
        validate_investigators({"kubernetes": lambda i: None, "terraform": lambda i: None})


def test_an_investigator_that_is_not_callable_is_refused():
    with pytest.raises(ValueError, match="callable"):
        validate_investigators({"kubernetes": "not a function"})


def test_the_result_is_read_only_and_independent_of_the_input():
    source = {"kubernetes": lambda i: None}
    checked = validate_investigators(source)
    with pytest.raises(TypeError):
        checked["security"] = lambda i: None
    source["security"] = lambda i: None
    assert set(checked) == {"kubernetes"}


def test_the_graph_accepts_the_read_only_mapping(tmp_path):
    path = str(tmp_path / "c.sqlite")
    initialize_checkpoint_db(path)
    checked = validate_investigators({"kubernetes": FakeInvestigator(crash_loop_finding())})
    with graph_session(path, checked) as graph:
        graph.invoke(new_platform_state(make_incident()), thread_config("inc-001"))
        assert graph.get_state(thread_config("inc-001")).next == ("approval",)


def test_the_default_mapping_has_the_three_specialists_and_starts_nothing(monkeypatch):
    from app.supervisor import mcp_tools

    def forbidden(*args, **kwargs):
        raise AssertionError("building the mapping must not open a session")

    monkeypatch.setattr(mcp_tools, "stdio_session", forbidden)
    mapping = default_investigators()
    assert set(mapping) == {"kubernetes", "observability", "security"}
    assert all(callable(fn) for fn in mapping.values())


def test_the_default_mapping_passes_no_embedding_model(monkeypatch):
    from app.supervisor import kubernetes_bridge

    seen = {}

    def recording(tools_provider, embedding_model=None):
        seen["embedding_model"] = embedding_model
        return lambda incident: None

    monkeypatch.setattr(kubernetes_bridge, "build_kubernetes_investigator", recording)
    default_investigators()
    # A shared model object would be shared across worker threads.
    assert seen["embedding_model"] is None


def test_the_module_documents_why_sharing_is_safe():
    assert "thread-safe" in module.__doc__
    assert "embedding model" in module.__doc__
