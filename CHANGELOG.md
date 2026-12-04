# Changelog

What changed in Churn, newest release first. Each commit adds its own lines here.

## 0.1.0 (in progress)

### Project

- Set up as a uv project: one Python package, `churn`, with the server's extra
  dependencies (asfquart, pyasn) behind a `server` extra so that client machines do
  not install the web framework. Python is pinned to 3.13 in `.python-version`.
- YAML configuration for both halves (`churn/config.py`) with defaults for every
  setting and a warning for settings that are not recognised.
- The wire format both halves share (`churn/wire.py`): ECDSA P-384 keys, request
  signing and verification, gzip-compressed JSON packets with a size limit on
  unpacking, and the latency histogram.
- The design decisions the project was built from are recorded in
  `docs/bbq/2026-12-04-churn.md`.
