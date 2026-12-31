"""
Compare how well Varuna's rules and a local language model spot secrets in text.

    python evals/run.py                      # Varuna only
    python evals/run.py --model qwen3.6      # and a model served by Ollama
"""
from __future__ import annotations

import argparse
import json
import math
import sys
import time
import urllib.request
from collections.abc import Callable
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from dataset import Case, build  # noqa: E402

from pypi_interceptor.analyzers import scan_for_pii  # noqa: E402

CREDENTIALS = {"api_key", "aws_key", "jwt_token", "bearer_token", "password", "private_key"}
PROMPT = """You check text before it leaves a company. Decide whether it contains a live secret: an actual password, \
API key, token, private key or credential that someone could use.

Placeholders, variable names, code that reads a secret from elsewhere, public keys, hashes and IDs are not secrets.

<text>
{text}
</text>

Does the text contain a live secret? Answer with one word, yes or no."""


def rules(text: str) -> bool:
    return any(f.finding_type in CREDENTIALS for f in scan_for_pii(body=text))


def language_model(model: str) -> Callable[[str], bool]:
    def ask(text: str) -> bool:
        request = {
            "model": model, "stream": False, "think": False,
            "options": {"temperature": 0, "seed": 1, "num_predict": 10},
            "messages": [{"role": "user", "content": PROMPT.format(text=text)}],
        }
        http = urllib.request.Request("http://localhost:11434/api/chat", json.dumps(request).encode())
        with urllib.request.urlopen(http, timeout=300) as response:
            answer = json.load(response)["message"]["content"].strip().lower().rstrip(".")
        if answer not in ("yes", "no"):
            raise ValueError(f"{model} answered {answer!r}")
        return answer == "yes"
    return ask


def interval(hits: int, total: int) -> str:
    """The share of hits with its 95% Wilson interval."""
    if not total:
        return "n/a"
    p, z = hits / total, 1.96
    centre = (p + z * z / (2 * total)) / (1 + z * z / total)
    margin = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / (1 + z * z / total)
    return f"{p:.0%} ({max(0, centre - margin):.0%}–{min(1, centre + margin):.0%})"


def evaluate(name: str, detect: Callable[[str], bool], cases: list[Case]) -> dict[str, list[bool]]:
    started, flagged = time.perf_counter(), []
    for case in cases:
        flagged.append(detect(case.text))
    each = (time.perf_counter() - started) / len(cases)
    caught = sum(f for f, c in zip(flagged, cases) if c.secret)
    false_alarms = sum(f for f, c in zip(flagged, cases) if not c.secret)
    secrets = sum(c.secret for c in cases)
    print(f"{name}: secrets caught {interval(caught, secrets)}, false alarms {interval(false_alarms, len(cases) - secrets)}, "
          f"precision {interval(caught, caught + false_alarms)}, {each * 1000:.2f} ms per text")
    by_category: dict[str, list[bool]] = {}
    for f, case in zip(flagged, cases):
        by_category.setdefault(case.category, []).append(f)
    return by_category


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--model")
    parser.add_argument("--seed", type=int, default=7)
    args = parser.parse_args()

    cases = build(args.seed)
    results = {"Varuna": evaluate("Varuna", rules, cases)}
    if args.model:
        results[args.model] = evaluate(args.model, language_model(args.model), cases)

    print(f"\n| Text | Secret? | {' | '.join(f'{name} flagged' for name in results)} |")
    print("|---|---|" + "---|" * len(results))
    labels = {case.category: case.secret for case in cases}
    for category in sorted(labels, key=lambda c: (not labels[c], c)):
        cells = [f"{sum(r[category])}/{len(r[category])}" for r in results.values()]
        print(f"| {category} | {'yes' if labels[category] else 'no'} | {' | '.join(cells)} |")


if __name__ == "__main__":
    main()
