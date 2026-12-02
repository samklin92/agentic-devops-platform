import pytest
from pydantic import ValidationError

from app.api.settings import Settings


def test_defaults_are_the_safe_ones():
    settings = Settings()
    assert settings.worker_count == 4
    assert settings.queue_limit == 8
    assert settings.capacity == 12
    assert settings.retry_after_seconds == 5
    assert settings.max_body_bytes == 16_384
    assert settings.allow_self_approval is False
    assert settings.expose_docs is False


def test_settings_cannot_be_changed_after_creation():
    with pytest.raises(ValidationError):
        Settings().allow_self_approval = True


def test_a_misspelt_setting_is_refused_in_the_constructor():
    with pytest.raises(ValidationError):
        Settings(allow_self_aproval=True)


def test_from_env_reads_and_converts_values():
    settings = Settings.from_env({
        "API_WORKER_COUNT": "2",
        "API_QUEUE_LIMIT": "0",
        "API_ALLOW_SELF_APPROVAL": "true",
        "API_REGISTRY_DB_PATH": "x/registry.db",
    })
    assert settings.worker_count == 2
    assert settings.queue_limit == 0
    assert settings.capacity == 2
    assert settings.allow_self_approval is True
    assert settings.registry_db_path == "x/registry.db"


def test_from_env_ignores_variables_without_the_prefix():
    assert Settings.from_env({"PATH": "/usr/bin", "HOME": "/root"}) == Settings()


def test_from_env_refuses_an_unknown_api_variable_and_names_only_the_key():
    with pytest.raises(ValueError) as error:
        Settings.from_env({"API_ALLOW_SELF_APROVAL": "super-secret-value"})
    assert "API_ALLOW_SELF_APROVAL" in str(error.value)
    assert "super-secret-value" not in str(error.value)


@pytest.mark.parametrize(
    "name, value",
    [
        ("worker_count", 0),
        ("worker_count", 65),
        ("queue_limit", -1),
        ("queue_limit", 1025),
        ("retry_after_seconds", 0),
        ("max_body_bytes", 100),
        ("max_body_bytes", 2_000_000),
        ("registry_db_path", ""),
    ],
)
def test_out_of_range_values_are_refused(name, value):
    with pytest.raises(ValidationError):
        Settings(**{name: value})


@pytest.mark.parametrize("raw", ["abc", "", "1.5"])
def test_a_value_that_is_not_a_number_is_refused(raw):
    with pytest.raises(ValidationError):
        Settings.from_env({"API_WORKER_COUNT": raw})


def test_an_empty_boolean_is_refused_rather_than_read_as_false():
    with pytest.raises(ValidationError):
        Settings.from_env({"API_ALLOW_SELF_APPROVAL": ""})


# ---- the environments allowlist ----


def test_the_default_environments():
    assert Settings().environments == ("production", "staging", "development")


def test_environments_can_be_given_as_a_comma_separated_list():
    settings = Settings.from_env({"API_ENVIRONMENTS": "prod, staging ,lab"})
    assert settings.environments == ("prod", "staging", "lab")


def test_environments_can_be_given_as_a_sequence():
    assert Settings(environments=["lab"]).environments == ("lab",)


@pytest.mark.parametrize(
    "value",
    ["", " , ", "Prod", "has space", "a_b", "x" * 33, "prod,prod", "1abc", "a;b"],
)
def test_bad_environments_are_refused(value):
    with pytest.raises(ValidationError):
        Settings.from_env({"API_ENVIRONMENTS": value})


# ---- the key file path ----


def test_no_key_file_is_the_default():
    assert Settings().api_keys_path is None


def test_the_key_file_path_can_come_from_the_environment():
    assert Settings.from_env({"API_API_KEYS_PATH": "/etc/platform/keys.json"}).api_keys_path == "/etc/platform/keys.json"


def test_an_empty_key_file_path_is_refused_rather_than_read_as_none():
    with pytest.raises(ValidationError):
        Settings.from_env({"API_API_KEYS_PATH": ""})


# ---- the decision timeout ----


def test_the_decision_timeout_defaults_to_thirty_seconds():
    assert Settings().decision_timeout_seconds == 30


def test_the_decision_timeout_can_come_from_the_environment():
    assert Settings.from_env({"API_DECISION_TIMEOUT_SECONDS": "5"}).decision_timeout_seconds == 5


@pytest.mark.parametrize("value", [0, -1, 301, 10_000])
def test_a_decision_timeout_out_of_range_is_refused(value):
    with pytest.raises(ValidationError):
        Settings(decision_timeout_seconds=value)
