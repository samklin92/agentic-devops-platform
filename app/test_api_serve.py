import socket
import threading
import time

import httpx2 as httpx
import pytest
import uvicorn
from fastapi import FastAPI

from app.api import serve
from app.api.main import create_app, create_app_from_env
from app.api.serve import build_server_config
from app.api.settings import Settings
from app.test_api_support import make_settings, shutdown
from app.test_supervisor_graph import FakeInvestigator, crash_loop_finding


# ---- the server configuration ----


def test_by_default_the_server_listens_locally_and_ignores_forwarded_headers():
    assert build_server_config(Settings()) == {
        "host": "127.0.0.1", "port": 8000, "proxy_headers": False, "forwarded_allow_ips": None}


def test_a_named_proxy_turns_forwarded_headers_on_for_that_proxy_only():
    config = build_server_config(Settings(forwarded_allow_ips=("10.0.0.1", "10.1.0.0/16")))
    assert config["proxy_headers"] is True
    assert config["forwarded_allow_ips"] == "10.0.0.1,10.1.0.0/16"


def test_there_is_no_way_to_ask_for_more_than_one_process():
    config = build_server_config(Settings(host="0.0.0.0", port=9000))
    assert "workers" not in config and "reload" not in config
    assert (config["host"], config["port"]) == ("0.0.0.0", 9000)


def test_the_server_never_trusts_every_address():
    for settings in (Settings(), Settings(forwarded_allow_ips=("10.0.0.1",))):
        assert build_server_config(settings)["forwarded_allow_ips"] != "*"


def test_main_runs_one_app_instance_with_the_configuration(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(uvicorn, "run", lambda app, **kwargs: calls.append((app, kwargs)))
    environ = {
        "API_REGISTRY_DB_PATH": str(tmp_path / "r.sqlite"),
        "API_CHECKPOINT_DB_PATH": str(tmp_path / "c.sqlite"),
        "API_PORT": "8123", "API_FORWARDED_ALLOW_IPS": "10.0.0.5",
    }
    monkeypatch.setattr(serve, "create_app", lambda settings: ("the-app", settings.port))
    serve.main(environ)
    assert calls == [(("the-app", 8123),
                      {"host": "127.0.0.1", "port": 8123, "proxy_headers": True,
                       "forwarded_allow_ips": "10.0.0.5"})]


def test_main_refuses_to_start_when_asked_to_trust_everyone(monkeypatch):
    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: pytest.fail("must not start"))
    with pytest.raises(ValueError):
        serve.main({"API_FORWARDED_ALLOW_IPS": "*"})


def test_main_refuses_a_misspelt_setting(monkeypatch):
    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: pytest.fail("must not start"))
    with pytest.raises(ValueError, match="Unknown settings"):
        serve.main({"API_FORWARDED_ALLOW_IP": "10.0.0.1"})


# ---- the factory for `uvicorn ... --factory` ----


def test_the_factory_builds_the_app_from_the_environment(monkeypatch, tmp_path):
    monkeypatch.setenv("API_REGISTRY_DB_PATH", str(tmp_path / "r.sqlite"))
    monkeypatch.setenv("API_CHECKPOINT_DB_PATH", str(tmp_path / "c.sqlite"))
    monkeypatch.setenv("API_WORKER_COUNT", "2")
    monkeypatch.setenv("API_RATE_LIMIT_PRINCIPAL_PER_MINUTE", "7")
    app = create_app_from_env()
    try:
        assert isinstance(app, FastAPI)
        assert app.state.settings.worker_count == 2
        assert app.state.settings.rate_limit_principal_per_minute == 7
    finally:
        app.state.runner.shutdown()


def test_the_factory_refuses_a_misspelt_setting(monkeypatch, tmp_path):
    monkeypatch.setenv("API_ALLOW_SELF_APROVAL", "true")
    with pytest.raises(ValueError, match="Unknown settings"):
        create_app_from_env()


# ---- a real server: who does the limiter think the caller is? ----


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class RunningServer:
    def __init__(self, tmp_path, **uvicorn_options):
        self.port = free_port()
        self.app = create_app(
            make_settings(tmp_path, rate_limit_auth_failures_per_minute=2),
            investigators={"kubernetes": FakeInvestigator(crash_loop_finding())},
        )
        config = uvicorn.Config(self.app, host="127.0.0.1", port=self.port,
                                log_level="warning", **uvicorn_options)
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def __enter__(self):
        self.thread.start()
        deadline = time.time() + 15
        while not self.server.started and time.time() < deadline:
            time.sleep(0.02)
        assert self.server.started
        return self

    def __exit__(self, *exc):
        self.server.should_exit = True
        self.thread.join(15)

    def statuses(self, forwarded_values):
        with httpx.Client(base_url=f"http://127.0.0.1:{self.port}") as client:
            return [client.get("/incidents", headers={"x-forwarded-for": value}).status_code
                    for value in forwarded_values]


def real_options(settings):
    """The uvicorn options the server entry point actually uses."""
    config = build_server_config(settings)
    return {k: config[k] for k in ("proxy_headers", "forwarded_allow_ips")}


@pytest.mark.slow
def test_uvicorns_own_default_trusts_localhost_which_is_why_the_config_says_so(tmp_path):
    # A bare uvicorn server believes X-Forwarded-For from a caller on 127.0.0.1.
    with RunningServer(tmp_path) as server:
        assert server.statuses([f"198.51.100.{n}" for n in range(1, 4)]) == [401, 401, 401]


@pytest.mark.slow
def test_without_a_trusted_proxy_a_forwarded_header_cannot_buy_a_fresh_budget(tmp_path):
    with RunningServer(tmp_path, **real_options(Settings())) as server:
        assert server.statuses([f"198.51.100.{n}" for n in range(1, 6)]) == [401, 401, 429, 429, 429]


@pytest.mark.slow
def test_a_trusted_proxy_is_believed_about_who_the_client_is(tmp_path):
    options = real_options(Settings(forwarded_allow_ips=("127.0.0.1",)))
    with RunningServer(tmp_path, **options) as server:
        # Each request names a different client, so each has its own budget.
        assert server.statuses([f"198.51.100.{n}" for n in range(1, 6)]) == [401] * 5


@pytest.mark.slow
def test_even_a_trusted_proxy_does_not_let_the_caller_choose_the_address(tmp_path):
    """The caller pre-fills the header; the proxy appends the real client last."""
    options = real_options(Settings(forwarded_allow_ips=("127.0.0.1",)))
    with RunningServer(tmp_path, **options) as server:
        values = [f"203.0.113.{n}, 198.51.100.7" for n in range(1, 6)]
        assert server.statuses(values) == [401, 401, 429, 429, 429]


@pytest.mark.slow
def test_a_proxy_that_is_not_the_caller_is_not_believed(tmp_path):
    # Only 10.0.0.1 is trusted; the caller is 127.0.0.1, so its header is ignored.
    options = real_options(Settings(forwarded_allow_ips=("10.0.0.1",)))
    with RunningServer(tmp_path, **options) as server:
        assert server.statuses([f"198.51.100.{n}" for n in range(1, 6)]) == [401, 401, 429, 429, 429]
