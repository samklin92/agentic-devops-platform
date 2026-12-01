"""Accessors for what the app factory put on app.state."""

from fastapi import Request

from app.api.registry import IncidentRegistry
from app.api.runner import BoundedRunner
from app.api.settings import Settings


def get_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_registry(request: Request) -> IncidentRegistry:
    return request.app.state.registry


def get_runner(request: Request) -> BoundedRunner:
    return request.app.state.runner
