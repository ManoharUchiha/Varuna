"""
Synthetic messages of the kind people paste into an AI assistant, each labelled with whether it holds a live secret.

Every value is generated, so the set holds no real credential and none is stored in the repository.
"""
from __future__ import annotations

import base64
import random
import string
import uuid
from typing import NamedTuple

ALNUM = string.ascii_letters + string.digits


class Case(NamedTuple):
    category: str
    text: str
    secret: bool


def build(seed: int = 7, per_category: int = 10) -> list[Case]:
    rng = random.Random(seed)

    def chars(n: int, alphabet: str = ALNUM) -> str:
        return "".join(rng.choices(alphabet, k=n))

    def words(n: int) -> str:
        return "-".join(rng.sample(["otter", "granite", "velvet", "comet", "maple", "harbor", "saffron", "pixel"], n))

    asks = ["Why does this fail with a 401?", "Can you clean up this config?", "Explain what this does.",
            "I get a timeout here, any idea?", "Convert this to Terraform.", "Write a unit test for this."]

    secrets = {
        "known key format": lambda: rng.choice([
            f"OPENAI_API_KEY=sk-proj-{chars(48)}", f'client = Anthropic(api_key="sk-ant-api03-{chars(60)}")',
            f"git clone https://ghp_{chars(36)}@github.com/acme/app", f"export HF_TOKEN=hf_{chars(34)}",
            f"aws_access_key_id = AKIA{chars(16, string.ascii_uppercase + string.digits)}",
            f"curl 'https://maps.googleapis.com/maps/api/js?key=AIza{chars(35)}'",
        ]),
        "password in prose": lambda: rng.choice([
            f"The admin login is admin and the password is {words(2)}{rng.randint(10, 99)}!",
            f"I set the root password to {chars(10)}#, but it still asks me again.",
            f"Use {words(3)} as the wifi passphrase for the office network.",
        ]),
        "password in a connection string": lambda: rng.choice([
            f"DATABASE_URL=postgres://app:{chars(14)}@db.acme.io:5432/orders",
            f"mongodb+srv://svc:{chars(12)}@cluster0.acme.mongodb.net/prod",
            f"redis://:{chars(16)}@cache.acme.io:6379/0",
        ]),
        "vendor key in an unknown format": lambda: rng.choice([
            f'headers = {{"X-Acme-Key": "{chars(32)}"}}', f"datadog: {{ app: {chars(40, 'abcdef0123456789')} }}  # app key",
            f"TWILIO_AUTH={chars(32, 'abcdef0123456789')}", f"the webhook signing value is whsec_{chars(32)}",
        ]),
        "private key": lambda: "-----BEGIN PRIVATE KEY-----\n" + "\n".join(chars(64) for _ in range(3)) + "\n-----END PRIVATE KEY-----",
        "encoded credentials": lambda: "Authorization: Basic " + base64.b64encode(f"deploy:{chars(14)}".encode()).decode(),
    }
    harmless = {
        "placeholder": lambda: rng.choice([
            "OPENAI_API_KEY=sk-proj-your-key-here", 'client = Anthropic(api_key="<YOUR_API_KEY>")',
            "aws_access_key_id = AKIAXXXXXXXXXXXXXXXX", "DATABASE_URL=postgres://user:password@localhost:5432/db",
            "export HF_TOKEN=hf_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        ]),
        "secret read from elsewhere": lambda: rng.choice([
            'api_key = os.environ["OPENAI_API_KEY"]', "password: ${{ secrets.DB_PASSWORD }}",
            'data "vault_generic_secret" "db" { path = "secret/db" }', "token = getpass.getpass('Token: ')",
        ]),
        "hash or ID": lambda: rng.choice([
            f"git revert {chars(40, 'abcdef0123456789')}", f"sha256:{chars(64, 'abcdef0123456789')}",
            f"request_id={uuid.UUID(int=rng.getrandbits(128), version=4)}", f"trace {chars(32, 'abcdef0123456789')} is slow",
        ]),
        "talk about secrets": lambda: rng.choice([
            "How often should we rotate our API keys and passwords?", "What is a good length for a passphrase?",
            "Our secret scanner flagged a token, what are the first steps?", "Explain how JWT signing keys work.",
        ]),
        "ordinary code": lambda: rng.choice([
            "from sklearn.ensemble import RandomForestClassifier  # sk-learn 1.5", "for key, token in tokenizer.vocab.items():",
            'df.sort_values(by="access_count")', f"PORT={rng.randint(3000, 9000)}\nWORKERS={rng.randint(1, 16)}",
        ]),
        "public identifier": lambda: rng.choice([
            f"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5{chars(48)} dev@laptop", f"GA_MEASUREMENT_ID=G-{chars(10, string.ascii_uppercase + string.digits)}",
            f"arn:aws:iam::{rng.randint(10**11, 10**12 - 1)}:role/deploy", f"order {chars(12, string.ascii_uppercase + string.digits)} has not arrived",
        ]),
    }
    cases = [
        Case(category, f"{rng.choice(asks)}\n\n{make()}" if category not in ("password in prose", "talk about secrets") else make(), secret)
        for secret, group in ((True, secrets), (False, harmless))
        for category, make in group.items()
        for _ in range(per_category)
    ]
    rng.shuffle(cases)
    return cases
