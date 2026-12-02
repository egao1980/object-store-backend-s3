"""Freeze botocore's profile selection as Lisp data.

Run from the repository root:

    uv run --with botocore python -I tests/fixtures/gen-profiles.py \
        > tests/botocore-profile-cases.lisp

For every case it makes a temporary HOME holding the case's files, clears
every AWS_* / BOTO_* variable, sets the case's variables, and records what
botocore.session.Session(profile=...).get_credentials() gives: the access
key, secret and token, or the exception's class name (None -> NoCredentials).

In file paths and variable values, {home} stands for the temporary HOME
(no trailing slash). A variable whose value is None is left unset.
"""

import os
import sys
import tempfile

import botocore
import botocore.session

CRED_DEFAULT_DEV = """[default]
aws_access_key_id = AKIDDEFAULT
aws_secret_access_key = SECRETDEFAULT

[dev]
aws_access_key_id = AKIDDEV
aws_secret_access_key = SECRETDEV
aws_session_token = TOKENDEV
"""

CRED_A_B = """[a]
aws_access_key_id = AKIDA
aws_secret_access_key = SECRETA

[b]
aws_access_key_id = AKIDB
aws_secret_access_key = SECRETB
"""

ENV_KEYS = {"AWS_ACCESS_KEY_ID": "AKIDENV", "AWS_SECRET_ACCESS_KEY": "SECRETENV"}


def keys(name, extra=""):
    return (f"aws_access_key_id = AKID{name}\n"
            f"aws_secret_access_key = SECRET{name}\n{extra}")


CASES = [
    # (name, doc, files {relative path: text}, env, explicit profile)
    ("default-profile", "no profile set: [default] of ~/.aws/credentials",
     {".aws/credentials": CRED_DEFAULT_DEV}, {}, None),
    ("no-files", "no files, no variables: no credentials",
     {}, {}, None),
    ("aws-profile", "AWS_PROFILE picks the section",
     {".aws/credentials": CRED_DEFAULT_DEV}, {"AWS_PROFILE": "dev"}, None),
    ("aws-default-profile", "AWS_DEFAULT_PROFILE picks the section",
     {".aws/credentials": CRED_DEFAULT_DEV}, {"AWS_DEFAULT_PROFILE": "dev"}, None),
    ("default-profile-var-first", "AWS_DEFAULT_PROFILE is read before AWS_PROFILE (#9)",
     {".aws/credentials": CRED_A_B},
     {"AWS_PROFILE": "a", "AWS_DEFAULT_PROFILE": "b"}, None),
    ("explicit-beats-profile-vars", ":profile beats AWS_DEFAULT_PROFILE and AWS_PROFILE",
     {".aws/credentials": CRED_A_B},
     {"AWS_PROFILE": "b", "AWS_DEFAULT_PROFILE": "b"}, "a"),
    ("explicit-profile-skips-env-keys", ":profile drops the environment keys",
     {".aws/credentials": CRED_DEFAULT_DEV}, dict(ENV_KEYS), "dev"),
    ("profile-var-keeps-env-keys", "AWS_PROFILE leaves the environment keys first",
     {".aws/credentials": CRED_DEFAULT_DEV},
     dict(ENV_KEYS, AWS_PROFILE="dev"), None),
    ("unknown-profile-var-with-env-keys", "AWS_PROFILE naming no profile fails even with environment keys (#9)",
     {".aws/credentials": CRED_DEFAULT_DEV},
     dict(ENV_KEYS, AWS_PROFILE="nosuch"), None),
    ("unknown-explicit-profile", "an explicit profile naming no profile fails",
     {".aws/credentials": CRED_DEFAULT_DEV}, dict(ENV_KEYS), "nosuch"),
    ("profile-var-default-without-files", "AWS_PROFILE=default with no files fails: a named profile must exist",
     {}, dict(ENV_KEYS, AWS_PROFILE="default"), None),
    ("explicit-default-without-files", ":profile \"default\" with no files fails",
     {}, {}, "default"),
    ("empty-profile-var", "an empty AWS_PROFILE names the profile \"\"",
     {".aws/credentials": CRED_DEFAULT_DEV}, {"AWS_PROFILE": ""}, None),
    ("empty-default-profile-var", "an empty AWS_DEFAULT_PROFILE still shadows AWS_PROFILE",
     {".aws/credentials": CRED_DEFAULT_DEV},
     {"AWS_DEFAULT_PROFILE": "", "AWS_PROFILE": "dev"}, None),
    ("profile-name-is-case-sensitive", "AWS_PROFILE=Dev does not find [dev]",
     {".aws/credentials": CRED_DEFAULT_DEV}, {"AWS_PROFILE": "Dev"}, None),
    ("config-default", "~/.aws/config [default] holds the default profile",
     {".aws/config": "[default]\n" + keys("CFGDEFAULT")}, {}, None),
    ("config-profile-default", "~/.aws/config [profile default] holds the default profile (#9)",
     {".aws/config": "[profile default]\n" + keys("CFGPROFDEFAULT")}, {}, None),
    ("config-default-then-profile-default", "[default] then [profile default]: the later section wins",
     {".aws/config": "[default]\n" + keys("D1") + "\n[profile default]\n" + keys("D2")}, {}, None),
    ("config-profile-default-then-default", "[profile default] then [default]: the later section wins",
     {".aws/config": "[profile default]\n" + keys("D2") + "\n[default]\n" + keys("D1")}, {}, None),
    ("config-profile-section", "~/.aws/config [profile dev]",
     {".aws/config": "[default]\nregion = eu-west-1\n\n[profile dev]\n" + keys("CFGDEV")},
     {"AWS_PROFILE": "dev"}, None),
    ("config-bare-section-is-not-a-profile", "~/.aws/config [dev] (no profile prefix) is not a profile",
     {".aws/config": "[dev]\n" + keys("CFGDEV")}, {"AWS_PROFILE": "dev"}, None),
    ("credentials-profile-prefix-is-literal", "~/.aws/credentials [profile dev] is the profile \"profile dev\"",
     {".aws/credentials": "[profile dev]\n" + keys("CREDPROFDEV")}, {"AWS_PROFILE": "dev"}, None),
    ("credentials-profile-prefix-name", "...so AWS_PROFILE=\"profile dev\" finds it",
     {".aws/credentials": "[profile dev]\n" + keys("CREDPROFDEV")}, {"AWS_PROFILE": "profile dev"}, None),
    ("config-quoted-profile-name", "[profile \"my dev\"] is the profile \"my dev\" (shlex)",
     {".aws/config": "[profile \"my dev\"]\n" + keys("QUOTED")}, {"AWS_PROFILE": "my dev"}, None),
    ("config-profile-extra-blanks", "[profile   dev] is the profile dev",
     {".aws/config": "[profile   dev]\n" + keys("BLANKS")}, {"AWS_PROFILE": "dev"}, None),
    ("config-profilex-prefix", "[profilex dev] is the profile dev: botocore only checks startswith(\"profile\")",
     {".aws/config": "[profilex dev]\n" + keys("PROFILEX")}, {"AWS_PROFILE": "dev"}, None),
    ("config-profile-three-words", "[profile a b] is not a profile",
     {".aws/config": "[profile a b]\n" + keys("AB")}, {"AWS_PROFILE": "a"}, None),
    ("config-profile-unbalanced-quote", "[profile \"dev] is not a profile (shlex fails)",
     {".aws/config": "[profile \"dev]\n" + keys("UNBAL")}, {"AWS_PROFILE": "dev"}, None),
    ("credentials-before-config", "keys in ~/.aws/credentials win over ~/.aws/config",
     {".aws/credentials": "[dev]\n" + keys("CRED"),
      ".aws/config": "[profile dev]\n" + keys("CFG")},
     {"AWS_PROFILE": "dev"}, None),
    ("credentials-section-without-keys", "a credentials section without aws_access_key_id falls through to config",
     {".aws/credentials": "[dev]\nregion = us-west-2\n",
      ".aws/config": "[profile dev]\n" + keys("CFG")},
     {"AWS_PROFILE": "dev"}, None),
    ("credentials-secret-only", "a credentials section with only the secret falls through to config",
     {".aws/credentials": "[dev]\naws_secret_access_key = LONESECRET\n",
      ".aws/config": "[profile dev]\n" + keys("CFG")},
     {"AWS_PROFILE": "dev"}, None),
    ("credentials-key-id-only", "a key id without its secret is partial, even when config has the secret",
     {".aws/credentials": "[dev]\naws_access_key_id = AKIDCRED\n",
      ".aws/config": "[profile dev]\naws_secret_access_key = SECRETCFG\n"},
     {"AWS_PROFILE": "dev"}, None),
    ("keys-are-not-mixed-across-files", "the token in config is not added to keys from credentials",
     {".aws/credentials": "[dev]\n" + keys("CRED"),
      ".aws/config": "[profile dev]\naws_session_token = TOKENCFG\n"},
     {"AWS_PROFILE": "dev"}, None),
    ("legacy-security-token", "aws_security_token is read when aws_session_token is absent",
     {".aws/credentials": "[default]\n" + keys("LEGACY", "aws_security_token = TOKENLEGACY\n")},
     {}, None),
    ("profile-without-keys", "a profile with no keys anywhere: no credentials",
     {".aws/config": "[profile dev]\nregion = eu-west-1\n"}, {"AWS_PROFILE": "dev"}, None),
    ("profile-only-in-credentials-explicit", "an explicit profile found only in ~/.aws/credentials",
     {".aws/credentials": CRED_DEFAULT_DEV, ".aws/config": "[default]\nregion = eu-west-1\n"},
     {}, "dev"),
    ("explicit-profile-from-config", "an explicit profile from ~/.aws/config beats the environment keys",
     {".aws/config": "[profile cfg]\n" + keys("CFG")}, dict(ENV_KEYS), "cfg"),
    ("credentials-default-section", "[DEFAULT] in ~/.aws/credentials gives its keys to every section",
     {".aws/credentials": "[DEFAULT]\n" + keys("INHERITED") + "\n[dev]\nregion = us-west-2\n"},
     {"AWS_PROFILE": "dev"}, None),
    ("credentials-default-section-is-not-a-profile", "AWS_PROFILE=DEFAULT does not name configparser's [DEFAULT]",
     {".aws/credentials": "[DEFAULT]\n" + keys("INHERITED") + "\n[dev]\nregion = us-west-2\n"},
     {"AWS_PROFILE": "DEFAULT"}, None),
    ("aws-config-file", "AWS_CONFIG_FILE replaces ~/.aws/config",
     {"alt/config": "[default]\n" + keys("ALTCFG"), ".aws/config": "[default]\n" + keys("HOMECFG")},
     {"AWS_CONFIG_FILE": "{home}/alt/config"}, None),
    ("aws-shared-credentials-file", "AWS_SHARED_CREDENTIALS_FILE replaces ~/.aws/credentials",
     {"alt/creds": "[default]\n" + keys("ALTCRED"), ".aws/credentials": "[default]\n" + keys("HOMECRED")},
     {"AWS_SHARED_CREDENTIALS_FILE": "{home}/alt/creds"}, None),
    ("aws-config-file-tilde", "AWS_CONFIG_FILE=~/alt/config expands ~",
     {"alt/config": "[default]\n" + keys("TILDE")}, {"AWS_CONFIG_FILE": "~/alt/config"}, None),
    ("aws-shared-credentials-file-variable", "AWS_SHARED_CREDENTIALS_FILE=$HOME/alt/creds expands $HOME",
     {"alt/creds": "[default]\n" + keys("DOLLAR")},
     {"AWS_SHARED_CREDENTIALS_FILE": "$HOME/alt/creds"}, None),
    ("aws-shared-credentials-file-braces", "AWS_SHARED_CREDENTIALS_FILE=${HOME}/alt/creds expands ${HOME}",
     {"alt/creds": "[default]\n" + keys("BRACES")},
     {"AWS_SHARED_CREDENTIALS_FILE": "${HOME}/alt/creds"}, None),
    ("aws-config-file-empty", "an empty AWS_CONFIG_FILE means no config file, not ~/.aws/config",
     {".aws/config": "[default]\n" + keys("HOMECFG")}, {"AWS_CONFIG_FILE": ""}, None),
    ("aws-config-file-missing", "AWS_CONFIG_FILE naming a missing file: its profiles do not exist",
     {".aws/config": "[profile dev]\n" + keys("HOMECFG")},
     {"AWS_CONFIG_FILE": "{home}/nope", "AWS_PROFILE": "dev"}, None),
    ("env-secret-only", "AWS_SECRET_ACCESS_KEY without AWS_ACCESS_KEY_ID: the environment passes",
     {".aws/credentials": CRED_DEFAULT_DEV}, {"AWS_SECRET_ACCESS_KEY": "SECRETENV"}, None),
    ("env-key-id-only", "AWS_ACCESS_KEY_ID without AWS_SECRET_ACCESS_KEY is partial",
     {".aws/credentials": CRED_DEFAULT_DEV}, {"AWS_ACCESS_KEY_ID": "AKIDENV"}, None),
    ("env-legacy-security-token", "AWS_SECURITY_TOKEN when AWS_SESSION_TOKEN is unset",
     {}, dict(ENV_KEYS, AWS_SECURITY_TOKEN="TOKENSEC"), None),
    ("config-parse-error-with-env-keys", "a broken ~/.aws/config fails even when the environment has keys",
     {".aws/config": "[default]\nthis is not an option\n"}, dict(ENV_KEYS), None),
]


def clean_environ(home):
    for name in list(os.environ):
        if name.startswith(("AWS_", "BOTO_")):
            del os.environ[name]
    os.environ["HOME"] = home
    # Never reach for instance metadata from a fixture run.
    os.environ["AWS_EC2_METADATA_DISABLED"] = "true"


def run_case(files, env, profile):
    with tempfile.TemporaryDirectory() as home:
        for rel, text in files.items():
            path = os.path.join(home, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as f:
                f.write(text)
        clean_environ(home)
        for name, value in env.items():
            os.environ[name] = value.replace("{home}", home)
        try:
            creds = botocore.session.Session(profile=profile).get_credentials()
        except Exception as e:  # recorded, not raised
            return ("error", type(e).__name__)
        if creds is None:
            return ("error", "NoCredentials")
        return ("keys", creds.access_key, creds.secret_key, creds.token)


def lisp(value):
    if value is None:
        return "nil"
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def main(out):
    out.write(f";;;; Generated by tests/fixtures/gen-profiles.py from botocore {botocore.__version__}.\n")
    out.write(";;;; Do not edit; re-run the generator (see README.md, Test).\n\n")
    out.write("(in-package #:object-store-backend-s3/tests)\n\n")
    out.write("(defparameter +botocore-profile-cases+\n  '(")
    for i, (name, doc, files, env, profile) in enumerate(CASES):
        result = run_case(files, env, profile)
        if result[0] == "keys":
            expect = "(:keys " + " ".join(lisp(v) for v in result[1:]) + ")"
        else:
            expect = f"(:error {lisp(result[1])})"
        files_l = " ".join(f"({lisp(p)} . {lisp(t)})" for p, t in files.items())
        env_l = " ".join(f"({lisp(n)} . {lisp(v)})" for n, v in env.items())
        if i:
            out.write("\n    ")
        out.write(f"(:name {lisp(name)}\n     :doc {lisp(doc)}\n"
                  f"     :files ({files_l})\n     :env ({env_l})\n"
                  f"     :profile {lisp(profile)}\n     :expect {expect})")
    out.write(")\n  \"botocore's Session(profile=PROFILE).get_credentials() for each case.\")\n")


if __name__ == "__main__":
    main(sys.stdout)
