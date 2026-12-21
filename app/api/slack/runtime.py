"""What the Slack route needs, built once by the app and only when enabled."""

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from app.api.runner import BoundedRunner
from app.api.settings import Settings
from app.api.slack.links import SlackLinks
from app.api.slack.replay import ReplayCache, ttl_for_skew
from app.api.slack.responder import SlackResponder, UrllibResponder

logger = logging.getLogger("app.api")


@dataclass(frozen=True)
class SlackRuntime:
    signing_secret: str = field(repr=False)  # empty: every request is refused
    app_id: str
    team_ids: frozenset[str]
    max_skew_seconds: int
    links: SlackLinks | None  # None: nobody can be resolved
    replay: ReplayCache
    clock: Callable[[], float]  # wall clock, for signature timestamps
    monotonic: Callable[[], float]
    runner: BoundedRunner  # the reply pool, separate from the graph's
    responder: SlackResponder


def build_slack_runtime(
    settings: Settings,
    *,
    links: SlackLinks | None = None,
    responder: SlackResponder | None = None,
    runner: BoundedRunner | None = None,
    clock: Callable[[], float] | None = None,
    monotonic: Callable[[], float] | None = None,
) -> SlackRuntime:
    clock = clock or time.time
    monotonic = monotonic or time.monotonic
    secret = settings.slack_signing_secret
    if secret is None:
        logger.error("Slack is enabled without a signing secret; "
                     "every Slack request is refused.")
    if links is None:
        if settings.slack_links_path is None:
            logger.error("Slack is enabled without a link file; "
                         "no Slack user can approve anything.")
        else:
            links = SlackLinks(settings.slack_links_path, monotonic=monotonic)
    skew = settings.slack_max_timestamp_skew_seconds
    return SlackRuntime(
        signing_secret=secret.get_secret_value() if secret is not None else "",
        app_id=settings.slack_app_id,
        team_ids=frozenset(settings.slack_team_ids),
        max_skew_seconds=skew,
        links=links,
        replay=ReplayCache(ttl_seconds=ttl_for_skew(skew), clock=monotonic),
        clock=clock,
        monotonic=monotonic,
        runner=runner or BoundedRunner(
            settings.slack_responder_workers,
            settings.slack_responder_capacity - settings.slack_responder_workers,
            name="slack-responder"),
        responder=responder or UrllibResponder(),
    )
