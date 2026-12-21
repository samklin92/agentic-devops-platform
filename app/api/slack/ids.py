"""Shapes of Slack identifiers, shared by the settings and the link file.

Slack ids are opaque. They are matched exactly and never normalised. The
prefix says the kind of object (T workspace, E Enterprise Grid organisation,
U user, W Enterprise Grid user). The length is left loose on purpose, because
Slack reserves the right to lengthen ids.

This module imports nothing from the app, so any layer can use it without an
import cycle.
"""

import re

APP_ID_PATTERN = re.compile(r"A[A-Z0-9]{2,63}")
TEAM_ID_PATTERN = re.compile(r"[TE][A-Z0-9]{2,63}")
USER_ID_PATTERN = re.compile(r"[UW][A-Z0-9]{2,63}")
