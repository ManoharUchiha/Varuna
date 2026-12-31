# Changelog

## 0.2.0

### Fixed

- Programs using `requests` or `urllib3` received empty responses while they were monitored.
- Streamed uploads through `httpx` failed while they were monitored.
- Requests made by `openai` 3 and `anthropic` 2 were not recorded: both now use `httpx2`.
- Only one of several concurrent async requests was recorded.
- Events still waiting when monitoring stopped were lost.
- Anthropic, GitHub, Hugging Face, Google and Slack keys, and OpenAI project keys, were not detected.
- Private keys, passwords in URLs, basic authentication credentials and keys in an unknown format were not detected, and placeholders such as `AKIAXXXXXXXXXXXXXXXX` were reported.
- The web dashboard could be opened from other machines. It now listens on `127.0.0.1` only.
- `varuna run script.py` could not import modules next to the script, and `varuna --version` failed.
- The calling library was reported as `requests` or `urllib3`.
- The first characters of a possible key were shown in reports.

### Added

- [An evaluation](evals/README.md) of the rules against a language model.

### Changed

- A key sent to the provider that issued it is no longer reported as a leak.
- Only environment variables that look like secrets are searched for.
- `from varuna import NetworkMonitor` works. `pypi_interceptor` still does too.
