"""Churn: Apache traffic and system health monitoring for a fleet of machines.

One package, two programs. `churn.client` runs on every web server, tails the
Apache JSON access logs and samples system statistics. `churn.server` runs on one
machine, receives what the clients send and serves the dashboard.
"""

__version__ = "0.1.0"
