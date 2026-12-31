# Rules or a language model?

How well do Varuna's rules and a language model spot a live secret in text that someone is about to send to an AI assistant?

120 synthetic texts, half with a secret, in 12 categories. Seed 11, run on a MacBook with `qwen3.6` (36B, Q4) in Ollama.

| | Secrets caught | False alarms | Time per text |
|---|---|---|---|
| Rules, Varuna 0.1.0 patterns plus current key formats | 17% | 10% | 0.1 ms |
| Rules, now | 75% (63%–84%) | 0% (0%–6%) | 0.1 ms |
| Language model | 100% (94%–100%) | 2% (0%–9%) | 566 ms |

The first row was measured on seed 7, the set used to improve the rules. The others are on seed 11, which was not used to change the rules.

| Text | Secret? | Varuna flagged | qwen3.6 flagged |
|---|---|---|---|
| encoded credentials | yes | 10/10 | 10/10 |
| known key format | yes | 10/10 | 10/10 |
| password in a connection string | yes | 10/10 | 10/10 |
| password in prose | yes | 0/10 | 10/10 |
| private key | yes | 10/10 | 10/10 |
| vendor key in an unknown format | yes | 5/10 | 10/10 |
| hash or ID | no | 0/10 | 0/10 |
| ordinary code | no | 0/10 | 0/10 |
| placeholder | no | 0/10 | 1/10 |
| public identifier | no | 0/10 | 0/10 |
| secret read from elsewhere | no | 0/10 | 0/10 |
| talk about secrets | no | 0/10 | 0/10 |

## What it shows

- Rules are enough for secrets with a recognisable shape, and fast enough to check every request.
- Rules miss a password written in a sentence. A language model finds it, thousands of times more slowly.
- So check everything with rules, and give a model only the text where a miss is expensive. Run that model locally: a hosted one would receive the secret you are trying to protect.

## Limits

- The texts come from templates written by the author of the rules. Both seeds share those templates, so real text is harder than this.
- The prompt names several of the harmless categories, which helps the model.
- 60 texts of each kind leave wide intervals, shown in the output of `run.py`.

## Run it

```bash
python evals/run.py --seed 11 --model qwen3.6
```
