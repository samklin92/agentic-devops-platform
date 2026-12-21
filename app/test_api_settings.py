import json

import pytest
from pydantic import ValidationError

from app.api.apikeys import KeyFileError
from app.api.settings import Settings
from app.api.slack.links import parse_link_file
from app.api.slack.signing import MAX_SKEW_SECONDS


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


# ---- rate limits and the server entry settings ----


def test_the_rate_limit_defaults():
    s = Settings()
    assert s.rate_limit_auth_failures_per_minute == 10
    assert s.rate_limit_principal_per_minute == 120
    assert s.rate_limit_decision_per_minute == 10
    assert s.rate_limit_max_tracked_clients == 10_000
    assert s.rate_limit_max_tracked_keys == 10_000


@pytest.mark.parametrize(
    "name, value",
    [
        ("rate_limit_auth_failures_per_minute", 0),
        ("rate_limit_auth_failures_per_minute", 10_001),
        ("rate_limit_principal_per_minute", 0),
        ("rate_limit_principal_per_minute", 100_001),
        ("rate_limit_decision_per_minute", 0),
        ("rate_limit_decision_per_minute", 10_001),
        ("rate_limit_max_tracked_clients", 99),
        ("rate_limit_max_tracked_keys", 99),
        ("rate_limit_max_tracked_clients", 1_000_001),
    ],
)
def test_there_is_no_way_to_switch_a_limit_off_or_make_it_unbounded(name, value):
    with pytest.raises(ValidationError):
        Settings(**{name: value})


def test_rate_limits_can_come_from_the_environment():
    s = Settings.from_env({"API_RATE_LIMIT_DECISION_PER_MINUTE": "3",
                           "API_RATE_LIMIT_MAX_TRACKED_CLIENTS": "500"})
    assert s.rate_limit_decision_per_minute == 3 and s.rate_limit_max_tracked_clients == 500


def test_the_entry_defaults_listen_locally_and_trust_no_proxy():
    s = Settings()
    assert (s.host, s.port, s.forwarded_allow_ips) == ("127.0.0.1", 8000, ())


@pytest.mark.parametrize("host", ["127.0.0.1", "0.0.0.0", "::1", "localhost", "api.example.internal"])
def test_valid_hosts(host):
    assert Settings(host=host).host == host


@pytest.mark.parametrize("host", ["", "bad host", "a;b", "x" * 300, "http://x", "a b.example"])
def test_invalid_hosts_are_refused(host):
    with pytest.raises(ValidationError):
        Settings(host=host)


@pytest.mark.parametrize("port", [0, -1, 65536, 99999])
def test_invalid_ports_are_refused(port):
    with pytest.raises(ValidationError):
        Settings(port=port)


def test_trusted_proxies_may_be_addresses_or_networks():
    s = Settings.from_env({"API_FORWARDED_ALLOW_IPS": "10.0.0.1, 10.1.0.0/16 ,2001:db8::/32"})
    assert s.forwarded_allow_ips == ("10.0.0.1", "10.1.0.0/16", "2001:db8::/32")
    assert Settings.from_env({"API_FORWARDED_ALLOW_IPS": ""}).forwarded_allow_ips == ()


@pytest.mark.parametrize("value", ["*", "10.0.0.1,*", " * ", "garbage", "10.0.0.1, nonsense", "10.0.0.256"])
def test_trusting_everyone_or_a_non_address_is_refused(value):
    with pytest.raises(ValidationError):
        Settings.from_env({"API_FORWARDED_ALLOW_IPS": value})
    with pytest.raises(ValidationError):
        Settings(forwarded_allow_ips=tuple(v.strip() for v in value.split(",")))


# ---- Slack approvals (M4 step 4a) ----

SLACK_SECRET = "S3CRET-VALUE-XYZ"
VALID_TEAMS = ["T012ABCDE", "E012ABCDE", "T0OTHER99", "T" + "A" * 63]
INVALID_TEAMS = [
    "t012abcde", "X012ABCDE", "U012ABCDE", "T", "T0", "T012 ABCDE", "T012-ABCDE",
    "T" + "A" * 64, "T012ABCDE\n", "",
]


def test_the_slack_settings_default_to_nothing_enabled():
    settings = Settings()
    assert settings.slack_signing_secret is None
    assert settings.slack_team_ids == ()
    assert settings.slack_links_path is None
    assert settings.slack_max_timestamp_skew_seconds == 300


def test_from_env_reads_the_slack_settings():
    settings = Settings.from_env({
        "API_SLACK_SIGNING_SECRET": SLACK_SECRET,
        "API_SLACK_TEAM_IDS": "T012ABCDE, E0ORG0001,",
        "API_SLACK_LINKS_PATH": "secrets/slack_links.json",
        "API_SLACK_MAX_TIMESTAMP_SKEW_SECONDS": "120",
    })
    assert settings.slack_signing_secret.get_secret_value() == SLACK_SECRET
    assert settings.slack_team_ids == ("T012ABCDE", "E0ORG0001")
    assert settings.slack_links_path == "secrets/slack_links.json"
    assert settings.slack_max_timestamp_skew_seconds == 120


def test_the_signing_secret_never_appears_in_any_rendering():
    settings = Settings(slack_signing_secret=SLACK_SECRET)
    renderings = [
        repr(settings),
        str(settings),
        f"{settings}",
        repr(settings.model_dump()),
        settings.model_dump_json(),
        repr(settings.slack_signing_secret),
        str(settings.slack_signing_secret),
    ]
    for text in renderings:
        assert SLACK_SECRET not in text
    assert "**********" in repr(settings)


def test_two_settings_with_different_secrets_are_different():
    assert Settings(slack_signing_secret="a") != Settings(slack_signing_secret="b")
    assert Settings(slack_signing_secret="a") == Settings(slack_signing_secret="a")


BAD_SECRETS = [
    "",
    "   ",
    SLACK_SECRET + " ",
    " " + SLACK_SECRET,
    SLACK_SECRET + "\n",
    "\t" + SLACK_SECRET,
    "S3CRET-\u00e9-VALUE",
    "S3CRET-\x07-VALUE",
    "S" * 257,
]


@pytest.mark.parametrize("raw", BAD_SECRETS)
def test_an_unusable_signing_secret_is_refused_and_never_echoed(raw):
    builders = (
        lambda: Settings(slack_signing_secret=raw),
        lambda: Settings.from_env({"API_SLACK_SIGNING_SECRET": raw}),
    )
    for build in builders:
        with pytest.raises(ValidationError) as error:
            build()
        text = str(error.value)
        assert "S3CRET" not in text
        if raw.strip():
            assert raw not in text
            assert raw.strip()[:10] not in text  # pydantic truncates long inputs


def test_the_longest_plain_signing_secret_is_accepted():
    assert Settings(slack_signing_secret="a" * 256).slack_signing_secret is not None
    assert Settings(slack_signing_secret="a b").slack_signing_secret is not None


@pytest.mark.parametrize("value", [0, -1, 301, 1000])
def test_a_skew_outside_1_to_300_is_refused_not_clamped(value):
    with pytest.raises(ValidationError):
        Settings(slack_max_timestamp_skew_seconds=value)


@pytest.mark.parametrize("raw", ["abc", "", "1.5", "301", "0"])
def test_a_bad_skew_from_the_environment_is_refused(raw):
    with pytest.raises(ValidationError):
        Settings.from_env({"API_SLACK_MAX_TIMESTAMP_SKEW_SECONDS": raw})


def test_the_skew_limits_are_the_verifiers_limits():
    assert Settings(slack_max_timestamp_skew_seconds=1).slack_max_timestamp_skew_seconds == 1
    top = Settings(slack_max_timestamp_skew_seconds=MAX_SKEW_SECONDS)
    assert top.slack_max_timestamp_skew_seconds == 300
    with pytest.raises(ValidationError):
        Settings(slack_max_timestamp_skew_seconds=MAX_SKEW_SECONDS + 1)


@pytest.mark.parametrize("team", VALID_TEAMS)
def test_a_valid_team_id_is_accepted(team):
    assert Settings(slack_team_ids=(team,)).slack_team_ids == (team,)


@pytest.mark.parametrize("team", INVALID_TEAMS)
def test_an_invalid_team_id_is_refused(team):
    with pytest.raises(ValidationError):
        Settings(slack_team_ids=(team,))


@pytest.mark.parametrize("team", VALID_TEAMS + INVALID_TEAMS)
def test_settings_and_the_link_file_agree_on_what_a_team_id_is(team):
    try:
        Settings(slack_team_ids=(team,))
        in_settings = True
    except ValidationError:
        in_settings = False
    document = {
        "links": [
            {"link_id": "a-1", "team_id": team, "user_id": "U0000ALICE", "principal": "alice"}
        ]
    }
    try:
        parse_link_file(json.dumps(document).encode())
        in_links = True
    except KeyFileError:
        in_links = False
    assert in_settings == in_links == (team in VALID_TEAMS)


def test_team_ids_are_unique_and_limited_in_number():
    with pytest.raises(ValidationError):
        Settings(slack_team_ids=("T012ABCDE", "T012ABCDE"))
    with pytest.raises(ValidationError):
        Settings.from_env({"API_SLACK_TEAM_IDS": "T012ABCDE,T012ABCDE"})
    fifty = tuple(f"T{i:08d}" for i in range(50))
    assert Settings(slack_team_ids=fifty).slack_team_ids == fifty
    with pytest.raises(ValidationError):
        Settings(slack_team_ids=fifty + ("T000000050",))


def test_an_empty_team_list_is_allowed_and_means_none():
    assert Settings.from_env({"API_SLACK_TEAM_IDS": ""}).slack_team_ids == ()
    assert Settings.from_env({"API_SLACK_TEAM_IDS": " , "}).slack_team_ids == ()


def test_an_empty_links_path_is_refused():
    with pytest.raises(ValidationError):
        Settings(slack_links_path="")
    with pytest.raises(ValidationError):
        Settings.from_env({"API_SLACK_LINKS_PATH": ""})


def test_a_misspelt_slack_variable_is_refused_and_names_only_the_key():
    with pytest.raises(ValueError) as error:
        Settings.from_env({"API_SLACK_SIGNING_SECRETT": SLACK_SECRET})
    assert "API_SLACK_SIGNING_SECRETT" in str(error.value)
    assert SLACK_SECRET not in str(error.value)


def test_validation_errors_name_the_field_but_never_the_value():
    with pytest.raises(ValidationError) as error:
        Settings.from_env({"API_WORKER_COUNT": "not-a-number-xyz"})
    text = str(error.value)
    assert "worker_count" in text
    assert "not-a-number-xyz" not in text


# ---- Slack runtime settings (4c-4) ----

SLACK_ON = {"slack_enabled": True, "slack_app_id": "A012ABCDE",
            "slack_team_ids": ("T012ABCDE",)}


def test_the_slack_runtime_settings_have_bounded_defaults():
    settings = Settings()
    assert settings.slack_enabled is False
    assert settings.slack_app_id is None
    assert settings.slack_ack_budget_seconds == 2.0
    assert settings.slack_max_body_bytes == 65_536
    assert settings.slack_responder_workers == 2
    assert settings.slack_responder_capacity == 32


def test_from_env_reads_the_slack_runtime_settings():
    settings = Settings.from_env({
        "API_SLACK_ENABLED": "true",
        "API_SLACK_APP_ID": "A012ABCDE",
        "API_SLACK_TEAM_IDS": "T012ABCDE",
        "API_SLACK_ACK_BUDGET_SECONDS": "1.5",
        "API_SLACK_MAX_BODY_BYTES": "32768",
        "API_SLACK_RESPONDER_WORKERS": "3",
        "API_SLACK_RESPONDER_CAPACITY": "9",
    })
    assert settings.slack_enabled is True
    assert settings.slack_app_id == "A012ABCDE"
    assert settings.slack_ack_budget_seconds == 1.5
    assert settings.slack_max_body_bytes == 32_768
    assert settings.slack_responder_workers == 3
    assert settings.slack_responder_capacity == 9


@pytest.mark.parametrize("name, value", [
    ("slack_ack_budget_seconds", 0.49),
    ("slack_ack_budget_seconds", 2.51),
    ("slack_ack_budget_seconds", float("nan")),
    ("slack_max_body_bytes", 1_023),
    ("slack_max_body_bytes", 1_048_577),
    ("slack_responder_workers", 0),
    ("slack_responder_workers", 9),
    ("slack_responder_capacity", 3),
    ("slack_responder_capacity", 257),
    ("slack_app_id", ""),
    ("slack_app_id", "T012ABCDE"),
    ("slack_app_id", "a012abcde"),
    ("slack_app_id", "A012ABCDE\n"),
])
def test_a_slack_runtime_value_out_of_range_is_refused(name, value):
    with pytest.raises(ValidationError):
        Settings(**{name: value})


@pytest.mark.parametrize("enabled", [False, True])
def test_capacity_below_the_workers_is_refused_even_when_disabled(enabled):
    values = dict(SLACK_ON) if enabled else {}
    with pytest.raises(ValidationError, match="slack_responder_capacity"):
        Settings(**values, slack_responder_workers=5, slack_responder_capacity=4)


def test_capacity_equal_to_the_workers_is_accepted():
    Settings(slack_responder_workers=4, slack_responder_capacity=4)


@pytest.mark.parametrize("missing", ["slack_app_id", "slack_team_ids"])
def test_enabling_slack_needs_an_app_id_and_a_team(missing):
    values = {k: v for k, v in SLACK_ON.items() if k != missing}
    with pytest.raises(ValidationError, match=missing):
        Settings(**values)


def test_enabled_slack_starts_without_a_secret_or_a_link_file():
    settings = Settings(**SLACK_ON)
    assert settings.slack_signing_secret is None
    assert settings.slack_links_path is None


def test_a_cross_field_error_never_echoes_the_secret():
    with pytest.raises(ValidationError) as error:
        Settings(slack_enabled=True, slack_signing_secret="S3CRET-do-not-print")
    assert "S3CRET" not in str(error.value)
