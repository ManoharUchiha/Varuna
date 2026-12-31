# Varuna

See what data your Python code sends over the network, and catch the credentials and personal data that should not be in it.

Varuna runs inside your Python process, so it reads requests before they are encrypted. It needs no proxy, certificate or admin rights.

```bash
pip install varuna
varuna run my_script.py
```

## Example

This program sends its prompt to Anthropic, with an OpenAI key pasted into it by mistake:

```python
import anthropic
from varuna import NetworkMonitor

with NetworkMonitor():
    anthropic.Anthropic().messages.create(
        model="...",
        max_tokens=100,
        messages=[{"role": "user", "content": "Why does this fail? OPENAI_API_KEY=sk-proj-..."}],
    )
```

Varuna reports the OpenAI key. It does not report the Anthropic key in the same request, because that one went to the provider that issued it:

```
Sensitive data found in 1 event(s):
  [CRITICAL] api.anthropic.com
    • OpenAI API key found in request (location: body)
```

## What it detects

| Kind | Examples |
|---|---|
| Credentials | Anthropic, OpenAI, AWS, GitHub, Hugging Face, Google and Slack keys, private keys, passwords in URLs, JWTs, bearer tokens |
| Secrets in your environment | The value of a variable such as `DB_PASSWORD`, wherever it appears |
| Your machine | Hostname, username, local IP addresses, paths in the home directory |
| Personal data | Email addresses, credit card numbers, US Social Security numbers |

Reports show redacted values only. Varuna sends nothing anywhere itself.

## Three ways to use it

```bash
varuna run my_script.py --its-own --arguments
varuna run -m my_module
varuna run --no-dashboard my_script.py    # only the report at the end
```

```python
from varuna import NetworkMonitor

with NetworkMonitor():
    ...

@NetworkMonitor.watch
def pipeline(): ...          # async functions work too

monitor = NetworkMonitor(show_dashboard=False).start()
...
report = monitor.stop()
assert not report.sensitive_events    # in a test, for example
```

## What it can see

| Traffic | Recorded |
|---|---|
| `requests`, `urllib3`, `httpx`, `httpx2`, `aiohttp`, `urllib` | URL, headers and up to 64 KB of the body |
| gRPC (`grpc`, not `grpc.aio`) | Method, metadata and the message of unary requests |
| DNS lookups | Name and addresses |
| Unencrypted sockets | Address and the first 512 bytes |

## Limitations

- **It is not a sandbox.** Code that wants to hide from Varuna can. Use it to audit code you mostly trust, not to contain malware.
- It cannot see child processes, `http.client` or TLS sockets used directly, or extensions written in C or Rust that do their own networking.
- A body that can only be read once, such as a generator, is marked as `[stream]` and not scanned, so that your program still sends it.
- It matches patterns, so it misses a password written in a sentence. In [an evaluation](evals/README.md) on 120 synthetic texts it caught 75% of the secrets with no false alarms.
- It reports. It does not block.
- Requests to localhost are not recorded.

## Development

```bash
pip install -e ".[test]"
pytest
```

## License

[MIT](LICENSE)
