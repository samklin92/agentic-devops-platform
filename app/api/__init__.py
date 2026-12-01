"""HTTP API for the Agentic DevOps Platform (Phase 2, milestone 3).

The Supervisor graph is synchronous and stays that way. The API runs it on
a bounded pool of worker threads, one SQLite connection and one freshly
built graph per job, and records who owns each incident in a registry of
its own. See docs/api.md.
"""
