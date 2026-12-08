"""Freeze botocore's full credential chain and its region / endpoint
resolution as Lisp data (#6).

Run from the repository root:

    uv run --with botocore python -I tests/fixtures/gen-chain.py \
        > tests/botocore-chain-cases.lisp

Each case gets a temporary HOME with the case's files, every AWS_* / BOTO_*
variable cleared (AWS_EC2_METADATA_DISABLED=true unless the case sets it),
then the case's variables. {home} is the temporary HOME, {port} the port of
a local stub server (STUB below) that stands in for the container endpoint,
IMDS, STS and the SSO portal. tests/chain-stub.lisp serves the same answers
for the Lisp side.

Credential cases record Session(profile=...).get_credentials()
.get_frozen_credentials(): (:keys key secret token) or (:error ClassName).
Region cases record session.create_client("s3"): (:client region endpoint)
or (:error ClassName).

A case may carry :pending "reason" (the Lisp side does not do it yet) or
:divergence "reason" (deliberately different); the test skips those and
counts them.
"""

import json
import os
import re
import sys
import tempfile
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import botocore
import botocore.credentials
import botocore.session
import botocore.tokens

FAR = "2099-01-01T00:00:00Z"


def creds_json(prefix, token=True, expiration=True):
    body = {"Code": "Success", "AccessKeyId": f"AKID{prefix}",
            "SecretAccessKey": f"SECRET{prefix}"}
    if token:
        body["Token"] = f"TOKEN{prefix}"
    if expiration:
        body["Expiration"] = FAR
    return json.dumps(body)


class STUB(BaseHTTPRequestHandler):
    """The stub every case talks to. Paths:

    /container/creds      GET: AKIDCONTAINER (+ "-" Authorization when sent)
    /container/fail       GET: 500
    /container/badjson    GET: 200 "not json"
    /imds/...             IMDSv2: PUT latest/api/token -> IMDSTOKEN; GET
                          latest/meta-data/iam/security-credentials/ -> role-a
                          and .../role-a -> AKIDIMDS (401 without the token)
    /imdsv1/...           token PUT 404; GETs need no token -> AKIDIMDSV1
    /imdsbroken/...       500 for everything
    /imdspartial/...      v2, but the credentials lack Token
    /sts                  POST AssumeRole / AssumeRoleWithWebIdentity (query
                          protocol). AccessKeyId ASIA-<role>-<source>, where
                          source is the Credential= key id of the signed
                          request, or WEB-<token>; SessionToken
                          TOKEN-<session name, "generated" for
                          botocore-session-*>[-<ExternalId>][-d<Duration>].
                          role/denied -> 403 AccessDenied.
    /sso/federation/credentials  GET (x-amz-sso_bearer_token): AKIDSSO-<account>-<role>-<token>;
                          token badtok -> 401 UnauthorizedException
    /oidc/token           POST CreateToken (JSON): accessToken REFRESHED-<refreshToken>,
                          expiresIn 3600, refreshToken NEW-<refreshToken>;
                          refreshToken badrefresh -> 400 InvalidGrantException
    """

    def log_message(self, *args):
        pass

    def reply(self, status, body, ctype="text/plain"):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def reply_error(self, status, code, message):
        data = json.dumps({"message": message}).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("x-amzn-ErrorType", code)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def oidc_token(self, body):
        req = json.loads(body or "{}")
        refresh = req.get("refreshToken", "")
        if req.get("grantType") != "refresh_token" or refresh == "badrefresh":
            return self.reply_error(400, "InvalidGrantException", "invalid_grant")
        self.reply(200, json.dumps({"accessToken": "REFRESHED-" + refresh, "expiresIn": 3600,
                                    "refreshToken": "NEW-" + refresh, "tokenType": "Bearer"}),
                   "application/json")

    def imds(self, method):
        prefix, _, rest = self.path.lstrip("/").partition("/")
        token = self.headers.get("x-aws-ec2-metadata-token")
        if prefix == "imdsbroken":
            return self.reply(500, "broken")
        if rest == "latest/api/token" and method == "PUT":
            if prefix == "imdsv1":
                return self.reply(404, "no token")
            return self.reply(200, "IMDSTOKEN")
        if prefix != "imdsv1" and token != "IMDSTOKEN":
            return self.reply(401, "token required")
        base = "latest/meta-data/iam/security-credentials/"
        if rest == base:
            return self.reply(200, "role-a")
        if rest == base + "role-a":
            if prefix == "imdspartial":
                return self.reply(200, creds_json("IMDS", token=False))
            return self.reply(200, creds_json("IMDSV1" if prefix == "imdsv1" else "IMDS"))
        return self.reply(404, "not found")

    def do_PUT(self):
        self.imds("PUT")

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path.startswith("/imds"):
            return self.imds("GET")
        if path == "/container/creds":
            auth = self.headers.get("Authorization")
            key = "CONTAINER" + (f"-{auth}" if auth else "")
            return self.reply(200, creds_json(key), "application/json")
        if path == "/container/fail":
            return self.reply(500, "fail")
        if path == "/container/badjson":
            return self.reply(200, "not json")
        if path == "/sso/federation/credentials":
            q = dict(urllib.parse.parse_qsl(query))
            tok = self.headers.get("x-amz-sso_bearer_token")
            if tok == "badtok":
                return self.reply_error(401, "UnauthorizedException", "Session token not found or invalid")
            body = {"roleCredentials": {
                "accessKeyId": f"AKIDSSO-{q.get('account_id')}-{q.get('role_name')}-{tok}",
                "secretAccessKey": "SECRETSSO", "sessionToken": "TOKENSSO",
                "expiration": 4070908800000}}
            return self.reply(200, json.dumps(body), "application/json")
        return self.reply(404, "not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode()
        if self.path == "/oidc/token":
            return self.oidc_token(raw)
        form = dict(urllib.parse.parse_qsl(raw))
        action = form.get("Action")
        role = form.get("RoleArn", "").rsplit("/", 1)[-1]
        if role == "denied":
            return self.reply(403, (
                '<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">'
                "<Error><Type>Sender</Type><Code>AccessDenied</Code>"
                "<Message>denied</Message></Error></ErrorResponse>"), "text/xml")
        auth = self.headers.get("Authorization") or ""
        if action == "AssumeRoleWithWebIdentity":
            source = "WEB-" + form.get("WebIdentityToken", "")
        else:
            at = auth.find("Credential=")
            source = auth[at + 11:].split("/", 1)[0] if at >= 0 else "UNSIGNED"
        name = form.get("RoleSessionName", "")
        token = "TOKEN-" + ("generated" if name.startswith("botocore-session-") else name)
        if form.get("ExternalId"):
            token += "-" + form["ExternalId"]
        if form.get("DurationSeconds"):
            token += "-d" + form["DurationSeconds"]
        self.reply(200, (
            f'<{action}Response xmlns="https://sts.amazonaws.com/doc/2011-06-15/">'
            f"<{action}Result><Credentials>"
            f"<AccessKeyId>ASIA-{role}-{source}</AccessKeyId>"
            f"<SecretAccessKey>SECRET-{role}</SecretAccessKey>"
            f"<SessionToken>{token}</SessionToken>"
            f"<Expiration>{FAR}</Expiration></Credentials>"
            f"<AssumedRoleUser><AssumedRoleId>AROA:{name}</AssumedRoleId>"
            f"<Arn>arn:aws:sts::123456789012:assumed-role/{role}/{name}</Arn>"
            f"</AssumedRoleUser></{action}Result>"
            f"<ResponseMetadata><RequestId>r</RequestId></ResponseMetadata>"
            f"</{action}Response>"), "text/xml")


def keys(name, extra=""):
    return (f"aws_access_key_id = AKID{name}\n"
            f"aws_secret_access_key = SECRET{name}\n{extra}")


def proc(json_text, code=0):
    return f"cat <<'EOF'\n{json_text}\nEOF\nexit {code}\n"


ENV_KEYS = {"AWS_ACCESS_KEY_ID": "AKIDENV", "AWS_SECRET_ACCESS_KEY": "SECRETENV"}
STS = {"AWS_ENDPOINT_URL_STS": "http://127.0.0.1:{port}/sts", "AWS_DEFAULT_REGION": "us-east-1"}
IMDS = {"AWS_EC2_METADATA_DISABLED": "false",
        "AWS_EC2_METADATA_SERVICE_ENDPOINT": "http://127.0.0.1:{port}/imds/"}
CONTAINER = {"AWS_CONTAINER_CREDENTIALS_FULL_URI": "http://127.0.0.1:{port}/container/creds"}
ROLE = "arn:aws:iam::123456789012:role/"
PROC_OK = json.dumps({"Version": 1, "AccessKeyId": "AKIDPROC", "SecretAccessKey": "SECRETPROC",
                      "SessionToken": "TOKENPROC", "Expiration": FAR})
PROC_CMD = "credential_process = sh {home}/p.sh\n"
BASE = {".aws/credentials": "[base]\n" + keys("BASE")}


def cfg(text, **more):
    files = {".aws/config": text}
    files.update(more)
    return files


SSO = {"AWS_ENDPOINT_URL_SSO": "http://127.0.0.1:{port}/sso",
       "AWS_ENDPOINT_URL_SSO_OIDC": "http://127.0.0.1:{port}/oidc"}
START = "https://d.awsapps.com/start"
SSO_PROFILE = "[profile dev]\nsso_account_id = 123456789012\nsso_role_name = Admin\n"
SSO_LEGACY = SSO_PROFILE + f"sso_start_url = {START}\nsso_region = us-east-1\n"
SSO_SESSION = (SSO_PROFILE + "sso_session = my-sso\n"
               f"[sso-session my-sso]\nsso_start_url = {START}\nsso_region = us-east-1\n")
REFRESH = {"clientId": "cid", "clientSecret": "csecret", "refreshToken": "rt1",
           "registrationExpiresAt": FAR}


def sso_cache(key, access_token, expires_at, extra=None):
    """The token cache file for KEY (start URL or session name)."""
    token = {"startUrl": START, "region": "us-east-1",
             "accessToken": access_token, "expiresAt": expires_at}
    token.update(extra or {})
    return {f".aws/sso/cache/{{sha1:{key}}}.json": json.dumps(token)}


# (name, doc, files, env, explicit profile, options)
CREDENTIAL_CASES = [
    # container (ECS / EKS Pod Identity)
    ("container-full-uri", "AWS_CONTAINER_CREDENTIALS_FULL_URI on loopback",
     {}, dict(CONTAINER), None, {}),
    ("container-auth-token", "AWS_CONTAINER_AUTHORIZATION_TOKEN goes in Authorization",
     {}, dict(CONTAINER, AWS_CONTAINER_AUTHORIZATION_TOKEN="tok123"), None, {}),
    ("container-auth-token-file", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE beats the token variable",
     {"token": "filetok"},
     dict(CONTAINER, AWS_CONTAINER_AUTHORIZATION_TOKEN="tok123",
          AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE="{home}/token"), None, {}),
    ("container-host-not-allowed", "a plain-http FULL_URI off loopback and the ECS / EKS hosts is refused",
     {}, {"AWS_CONTAINER_CREDENTIALS_FULL_URI": "http://example.com/creds"}, None, {}),
    ("container-server-error", "a 500 from the container endpoint fails the chain",
     {}, {"AWS_CONTAINER_CREDENTIALS_FULL_URI": "http://127.0.0.1:{port}/container/fail"}, None, {}),
    ("container-bad-json", "a body that is not JSON fails the chain",
     {}, {"AWS_CONTAINER_CREDENTIALS_FULL_URI": "http://127.0.0.1:{port}/container/badjson"}, None, {}),
    ("env-before-container", "environment keys come before the container",
     {}, dict(CONTAINER, **ENV_KEYS), None, {}),
    ("shared-file-before-container", "~/.aws/credentials comes before the container",
     {".aws/credentials": "[default]\n" + keys("DEFAULT")}, dict(CONTAINER), None, {}),
    ("container-before-imds", "the container comes before IMDS",
     {}, dict(CONTAINER, **IMDS), None, {}),
    # IMDS
    ("imds-v2", "IMDSv2: token, role name, then the role's credentials",
     {}, dict(IMDS), None, {}),
    ("imds-disabled", "AWS_EC2_METADATA_DISABLED=true skips IMDS",
     {}, dict(IMDS, AWS_EC2_METADATA_DISABLED="true"), None, {}),
    ("imds-disabled-any-case", "AWS_EC2_METADATA_DISABLED is case-insensitive",
     {}, dict(IMDS, AWS_EC2_METADATA_DISABLED="TRUE"), None, {}),
    ("imds-v1-fallback", "no token (404 on PUT): IMDSv1 GETs",
     {}, dict(IMDS, AWS_EC2_METADATA_SERVICE_ENDPOINT="http://127.0.0.1:{port}/imdsv1/"), None, {}),
    ("imds-v1-disabled", "no token and AWS_EC2_METADATA_V1_DISABLED: an error",
     {}, dict(IMDS, AWS_EC2_METADATA_SERVICE_ENDPOINT="http://127.0.0.1:{port}/imdsv1/",
              AWS_EC2_METADATA_V1_DISABLED="true"), None, {}),
    ("imds-endpoint-from-profile", "ec2_metadata_service_endpoint in the profile",
     cfg("[default]\nec2_metadata_service_endpoint = http://127.0.0.1:{port}/imds/\n"),
     {"AWS_EC2_METADATA_DISABLED": "false"}, None, {}),
    ("imds-endpoint-without-slash", "an endpoint without a trailing slash",
     {}, dict(IMDS, AWS_EC2_METADATA_SERVICE_ENDPOINT="http://127.0.0.1:{port}/imds"), None, {}),
    ("imds-broken", "IMDS answering 500: no credentials",
     {}, dict(IMDS, AWS_EC2_METADATA_SERVICE_ENDPOINT="http://127.0.0.1:{port}/imdsbroken/"), None, {}),
    ("imds-partial", "IMDS credentials without Token: no credentials",
     {}, dict(IMDS, AWS_EC2_METADATA_SERVICE_ENDPOINT="http://127.0.0.1:{port}/imdspartial/"), None, {}),
    ("shared-file-before-imds", "~/.aws/credentials comes before IMDS",
     {".aws/credentials": "[default]\n" + keys("DEFAULT")}, dict(IMDS), None, {}),
    # credential_process
    ("process", "credential_process prints Version 1 JSON",
     cfg("[default]\n" + PROC_CMD, **{"p.sh": proc(PROC_OK)}), {}, None, {"posix": True}),
    ("process-no-expiration", "credential_process without Expiration or SessionToken",
     cfg("[default]\n" + PROC_CMD,
         **{"p.sh": proc(json.dumps({"Version": 1, "AccessKeyId": "AKIDP2", "SecretAccessKey": "S2"}))}),
     {}, None, {"posix": True}),
    ("process-version-2", "Version other than 1 is an error",
     cfg("[default]\n" + PROC_CMD,
         **{"p.sh": proc(json.dumps({"Version": 2, "AccessKeyId": "A", "SecretAccessKey": "S"}))}),
     {}, None, {"posix": True}),
    ("process-exit-1", "a non-zero exit is an error",
     cfg("[default]\n" + PROC_CMD, **{"p.sh": "echo nope >&2\nexit 1\n"}), {}, None, {"posix": True}),
    ("process-missing-secret", "JSON without SecretAccessKey is an error",
     cfg("[default]\n" + PROC_CMD, **{"p.sh": proc(json.dumps({"Version": 1, "AccessKeyId": "A"}))}),
     {}, None, {"posix": True}),
    ("process-in-credentials-file", "credential_process in ~/.aws/credentials counts too",
     {".aws/credentials": "[default]\n" + PROC_CMD, "p.sh": proc(PROC_OK)}, {}, None, {"posix": True}),
    ("shared-keys-before-process", "keys in ~/.aws/credentials come before credential_process",
     cfg("[default]\n" + PROC_CMD, **{".aws/credentials": "[default]\n" + keys("CRED"),
                                     "p.sh": proc(PROC_OK)}), {}, None, {"posix": True}),
    ("process-before-config-keys", "credential_process comes before keys in ~/.aws/config",
     cfg("[default]\n" + keys("CFG") + PROC_CMD, **{"p.sh": proc(PROC_OK)}), {}, None, {"posix": True}),
    ("env-before-process", "environment keys come before credential_process",
     cfg("[default]\n" + PROC_CMD, **{"p.sh": proc(PROC_OK)}), dict(ENV_KEYS), None, {"posix": True}),
    # assume role
    ("assume-role", "role_arn + source_profile: STS AssumeRole signed with the source keys",
     cfg(f"[profile dev]\nrole_arn = {ROLE}r1\nsource_profile = base\n", **BASE),
     dict(STS, AWS_PROFILE="dev"), None, {}),
    ("assume-role-session-name", "role_session_name, external_id, duration_seconds are sent",
     cfg(f"[profile dev]\nrole_arn = {ROLE}r1\nsource_profile = base\n"
         "role_session_name = mysess\nexternal_id = ext9\nduration_seconds = 900\n", **BASE),
     dict(STS), "dev", {}),
    ("assume-role-chained", "a source profile that assumes a role itself",
     cfg(f"[profile dev]\nrole_arn = {ROLE}r1\nsource_profile = mid\n"
         f"[profile mid]\nrole_arn = {ROLE}r2\nsource_profile = base\n", **BASE),
     dict(STS), "dev", {}),
    ("assume-role-self-source", "a profile with keys may name itself as source_profile",
     cfg(f"[profile dev]\nrole_arn = {ROLE}r1\nsource_profile = dev\n" + keys("SELF")),
     dict(STS), "dev", {}),
    ("assume-role-loop", "a source_profile loop is an error",
     cfg(f"[profile a]\nrole_arn = {ROLE}r1\nsource_profile = b\n"
         f"[profile b]\nrole_arn = {ROLE}r2\nsource_profile = a\n"),
     dict(STS), "a", {}),
    ("assume-role-missing-source", "a source_profile that does not exist is an error",
     cfg(f"[profile dev]\nrole_arn = {ROLE}r1\nsource_profile = nosuch\n"), dict(STS), "dev", {}),
    ("assume-role-no-source", "role_arn without source_profile or credential_source is an error",
     cfg(f"[profile dev]\nrole_arn = {ROLE}r1\n"), dict(STS), "dev", {}),
    ("assume-role-both-sources", "source_profile and credential_source together is an error",
     cfg(f"[profile dev]\nrole_arn = {ROLE}r1\nsource_profile = base\ncredential_source = Environment\n",
         **BASE), dict(STS), "dev", {}),
    ("assume-role-source-without-keys", "a source profile with no credentials is an error",
     cfg(f"[profile dev]\nrole_arn = {ROLE}r1\nsource_profile = empty\n[profile empty]\nregion = us-east-1\n"),
     dict(STS), "dev", {}),
    ("assume-role-credential-source-environment", "credential_source = Environment",
     cfg(f"[profile dev]\nrole_arn = {ROLE}r1\ncredential_source = Environment\n"),
     dict(STS, **ENV_KEYS), "dev", {}),
    ("assume-role-credential-source-container", "credential_source = EcsContainer",
     cfg(f"[profile dev]\nrole_arn = {ROLE}r1\ncredential_source = EcsContainer\n"),
     dict(STS, **CONTAINER), "dev", {}),
    ("assume-role-credential-source-imds", "credential_source = Ec2InstanceMetadata",
     cfg(f"[profile dev]\nrole_arn = {ROLE}r1\ncredential_source = Ec2InstanceMetadata\n"),
     dict(STS, **IMDS), "dev", {}),
    ("assume-role-credential-source-unknown", "an unknown credential_source is an error",
     cfg(f"[profile dev]\nrole_arn = {ROLE}r1\ncredential_source = Bogus\n"), dict(STS), "dev", {}),
    ("assume-role-credential-source-empty", "credential_source = Environment with no keys is an error",
     cfg(f"[profile dev]\nrole_arn = {ROLE}r1\ncredential_source = Environment\n"), dict(STS), "dev", {}),
    ("assume-role-denied", "STS answering AccessDenied is an error",
     cfg(f"[profile dev]\nrole_arn = {ROLE}denied\nsource_profile = base\n", **BASE),
     dict(STS), "dev", {}),
    ("assume-role-before-shared-keys", "role_arn wins over keys in the same profile",
     {".aws/credentials": f"[dev]\n{keys('DEV')}role_arn = {ROLE}r1\nsource_profile = base\n"
                          f"[base]\n{keys('BASE')}"},
     dict(STS, AWS_PROFILE="dev"), None, {}),
    ("assume-role-from-credentials-file", "role_arn in ~/.aws/credentials (profiles are merged)",
     {".aws/credentials": f"[dev]\nrole_arn = {ROLE}r1\nsource_profile = base\n[base]\n{keys('BASE')}"},
     dict(STS), "dev", {}),
    ("assume-role-source-process", "a source profile with credential_process",
     cfg(f"[profile dev]\nrole_arn = {ROLE}r1\nsource_profile = p\n[profile p]\n" + PROC_CMD,
         **{"p.sh": proc(PROC_OK)}), dict(STS), "dev", {"posix": True}),
    ("env-before-assume-role", "environment keys come before assume-role under AWS_PROFILE",
     cfg(f"[profile dev]\nrole_arn = {ROLE}r1\nsource_profile = base\n", **BASE),
     dict(STS, AWS_PROFILE="dev", **ENV_KEYS), None, {}),
    ("assume-role-default-region", "no region: STS still answers at AWS_ENDPOINT_URL_STS",
     cfg(f"[profile dev]\nrole_arn = {ROLE}r1\nsource_profile = base\n", **BASE),
     {"AWS_ENDPOINT_URL_STS": "http://127.0.0.1:{port}/sts"}, "dev", 
     {"divergence": "STS signs for the backend region (us-east-1 by default); a bare botocore Session has none (NoRegionError)"}),
    # web identity
    ("web-identity-env", "AWS_WEB_IDENTITY_TOKEN_FILE + AWS_ROLE_ARN (EKS IRSA)",
     {"wid": "jwt1"},
     dict(STS, AWS_WEB_IDENTITY_TOKEN_FILE="{home}/wid", AWS_ROLE_ARN=ROLE + "web",
          AWS_ROLE_SESSION_NAME="ws"), None, {}),
    ("web-identity-profile", "web_identity_token_file + role_arn in the profile",
     cfg(f"[profile dev]\nweb_identity_token_file = {{home}}/wid\nrole_arn = {ROLE}web\n",
         **{"wid": "jwt2"}), dict(STS), "dev", {}),
    ("web-identity-no-role", "a web identity token without a role is an error",
     {"wid": "jwt1"}, dict(STS, AWS_WEB_IDENTITY_TOKEN_FILE="{home}/wid"), None, {}),
    ("web-identity-env-off-with-explicit-profile", "an explicit profile ignores the web identity variables",
     {".aws/credentials": "[dev]\n" + keys("DEV"), "wid": "jwt1"},
     dict(STS, AWS_WEB_IDENTITY_TOKEN_FILE="{home}/wid", AWS_ROLE_ARN=ROLE + "web"), "dev", {}),
    ("web-identity-before-shared-keys", "web identity comes before ~/.aws/credentials",
     {".aws/credentials": "[default]\n" + keys("DEFAULT"), "wid": "jwt1"},
     dict(STS, AWS_WEB_IDENTITY_TOKEN_FILE="{home}/wid", AWS_ROLE_ARN=ROLE + "web"), None, {}),
    ("env-before-web-identity", "environment keys come before web identity",
     {"wid": "jwt1"},
     dict(STS, AWS_WEB_IDENTITY_TOKEN_FILE="{home}/wid", AWS_ROLE_ARN=ROLE + "web", **ENV_KEYS),
     None, {}),
    # SSO
    ("sso-no-token", "an SSO profile without a cached token is an error",
     cfg("[profile dev]\nsso_start_url = https://d.awsapps.com/start\nsso_region = us-east-1\n"
         "sso_account_id = 123456789012\nsso_role_name = Admin\n"),
     {"AWS_ENDPOINT_URL_SSO": "http://127.0.0.1:{port}/sso"}, "dev", {}),
    ("sso-missing-config", "an SSO profile missing sso_region is an error",
     cfg("[profile dev]\nsso_start_url = https://d.awsapps.com/start\n"
         "sso_account_id = 123456789012\nsso_role_name = Admin\n"), {}, "dev", {}),
    ("sso-legacy-token", "sso_start_url + a cached token: GetRoleCredentials",
     cfg("[profile dev]\nsso_start_url = https://d.awsapps.com/start\nsso_region = us-east-1\n"
         "sso_account_id = 123456789012\nsso_role_name = Admin\n",
         **{".aws/sso/cache/{sha1:https://d.awsapps.com/start}.json":
            json.dumps({"accessToken": "ssotok", "expiresAt": FAR,
                        "startUrl": "https://d.awsapps.com/start", "region": "us-east-1"})}),
     dict(SSO), "dev", {}),
    ("sso-legacy-expired", "a legacy cached token past expiresAt is refused before the call",
     cfg(SSO_LEGACY, **sso_cache(START, "ssotok", "{now-60}")), dict(SSO), "dev", {}),
    ("sso-legacy-unauthorized", "GetRoleCredentials answering 401 is an error",
     cfg(SSO_LEGACY, **sso_cache(START, "badtok", FAR)), dict(SSO), "dev", {}),
    ("sso-legacy-invalid-token", "a cached token without expiresAt is an error",
     cfg(SSO_LEGACY, **{f".aws/sso/cache/{{sha1:{START}}}.json": json.dumps({"accessToken": "t"})}),
     dict(SSO), "dev", {}),
    ("sso-legacy-session-key-ignored", "a legacy profile does not read the sso-session cache key",
     cfg(SSO_LEGACY, **sso_cache("my-sso", "ssotok", FAR)), dict(SSO), "dev", {}),
    ("sso-session-token", "sso_session: the cache key is sha1(session name)",
     cfg(SSO_SESSION, **sso_cache("my-sso", "sesstok", FAR)), dict(SSO), "dev", {}),
    ("sso-session-no-token", "sso_session without a cached token is an error",
     cfg(SSO_SESSION, **sso_cache(START, "ssotok", FAR)), dict(SSO), "dev", {}),
    ("sso-session-refresh", "a token inside the 15-minute window is refreshed (CreateToken)",
     cfg(SSO_SESSION, **sso_cache("my-sso", "oldtok", "{now+300}", REFRESH)), dict(SSO), "dev", {}),
    ("sso-session-refresh-expired", "an expired token with a refresh token is refreshed",
     cfg(SSO_SESSION, **sso_cache("my-sso", "oldtok", "{now-60}", REFRESH)), dict(SSO), "dev", {}),
    ("sso-session-refresh-outside-window", "a token with more than 15 minutes left is used as is",
     cfg(SSO_SESSION, **sso_cache("my-sso", "oldtok", "{now+3600}", REFRESH)), dict(SSO), "dev", {}),
    ("sso-session-refresh-fails", "a failed refresh keeps a token that has not expired",
     cfg(SSO_SESSION, **sso_cache("my-sso", "oldtok", "{now+300}",
                                  dict(REFRESH, refreshToken="badrefresh"))), dict(SSO), "dev", {}),
    ("sso-session-refresh-fails-expired", "a failed refresh of an expired token is an error",
     cfg(SSO_SESSION, **sso_cache("my-sso", "oldtok", "{now-60}",
                                  dict(REFRESH, refreshToken="badrefresh"))), dict(SSO), "dev", {}),
    ("sso-session-expired-no-refresh", "an expired token without refresh fields is an error",
     cfg(SSO_SESSION, **sso_cache("my-sso", "oldtok", "{now-60}")), dict(SSO), "dev", {}),
    ("sso-session-registration-expired", "an expired client registration means no refresh",
     cfg(SSO_SESSION, **sso_cache("my-sso", "oldtok", "{now-60}",
                                  dict(REFRESH, registrationExpiresAt="{now-60}"))), dict(SSO), "dev", {}),
    ("sso-session-missing", "sso_session naming a missing [sso-session] is an error",
     cfg(SSO_PROFILE + "sso_session = nosuch\n"), dict(SSO), "dev", {}),
    ("sso-session-inconsistent", "a profile value that differs from its sso-session is an error",
     cfg(SSO_SESSION.replace("sso_session = my-sso\n", "sso_session = my-sso\nsso_region = eu-west-1\n"),
         **sso_cache("my-sso", "sesstok", FAR)), dict(SSO), "dev", {}),
    ("sso-as-source-profile", "an SSO profile as an assume-role source_profile",
     cfg(SSO_LEGACY + f"[profile top]\nrole_arn = {ROLE}r1\nsource_profile = dev\n",
         **sso_cache(START, "ssotok", FAR)), dict(SSO, **STS), "top", {}),
    ("sso-session-as-source-profile", "an sso-session profile as a source_profile",
     cfg(SSO_SESSION + f"[profile top]\nrole_arn = {ROLE}r1\nsource_profile = dev\n",
         **sso_cache("my-sso", "sesstok", FAR)), dict(SSO, **STS), "top", {}),
    ("sso-session-source-own-session", "a source_profile's token comes from its own sso-session",
     cfg(SSO_SESSION + f"[profile top]\nrole_arn = {ROLE}r1\nsource_profile = dev\n"
         "sso_session = top-sso\n"
         f"[sso-session top-sso]\nsso_start_url = {START}\nsso_region = us-east-1\n",
         **sso_cache("my-sso", "sesstok", FAR), **sso_cache("top-sso", "toptok", FAR)),
     dict(SSO, **STS), "top", {}),
    ("sso-session-source-refresh", "a source_profile's sso-session token is refreshed",
     cfg(SSO_SESSION + f"[profile top]\nrole_arn = {ROLE}r1\nsource_profile = dev\n",
         **sso_cache("my-sso", "oldtok", "{now+300}", REFRESH)), dict(SSO, **STS), "top", {}),
]


# (name, doc, files, env, explicit profile, options)
REGION_CASES = [
    ("defaults", "nothing set: us-east-1 and the global endpoint", {}, {}, None, {}),
    ("default-region-env", "AWS_DEFAULT_REGION", {}, {"AWS_DEFAULT_REGION": "eu-west-1"}, None, {}),
    ("profile-region", "region in [default]", cfg("[default]\nregion = ap-south-1\n"), {}, None, {}),
    ("env-region-beats-profile", "AWS_DEFAULT_REGION beats the profile's region",
     cfg("[default]\nregion = ap-south-1\n"), {"AWS_DEFAULT_REGION": "eu-west-1"}, None, {}),
    ("named-profile-region", "AWS_PROFILE's region",
     cfg("[default]\nregion = ap-south-1\n[profile dev]\nregion = eu-central-1\n"),
     {"AWS_PROFILE": "dev"}, None, {}),
    ("explicit-profile-region", "an explicit profile's region",
     cfg("[profile dev]\nregion = eu-central-1\n"), {}, "dev", {}),
    ("region-in-credentials-file", "region in ~/.aws/credentials (profiles are merged)",
     {".aws/credentials": "[default]\nregion = sa-east-1\n" + keys("D")}, {}, None, {}),
    ("china-region", "cn-north-1 is in the aws-cn partition",
     {}, {"AWS_DEFAULT_REGION": "cn-north-1"}, None, {}),
    ("aws-region-env", "AWS_REGION",
     {}, {"AWS_REGION": "eu-west-3"}, None,
     {"divergence": "AWS_REGION is read before AWS_DEFAULT_REGION (AWS SDK convention, kept from 0.2)"}),
    ("endpoint-url-s3", "AWS_ENDPOINT_URL_S3", {}, {"AWS_ENDPOINT_URL_S3": "http://minio:9000"}, None, {}),
    ("endpoint-url", "AWS_ENDPOINT_URL", {}, {"AWS_ENDPOINT_URL": "http://all:4566"}, None, {}),
    ("endpoint-url-s3-beats-global", "AWS_ENDPOINT_URL_S3 beats AWS_ENDPOINT_URL",
     {}, {"AWS_ENDPOINT_URL_S3": "http://minio:9000", "AWS_ENDPOINT_URL": "http://all:4566"}, None, {}),
    ("endpoint-url-sts-ignored", "AWS_ENDPOINT_URL_STS does not move S3",
     {}, {"AWS_ENDPOINT_URL_STS": "http://sts:1"}, None, {}),
    ("profile-endpoint-url", "endpoint_url in the profile",
     cfg("[default]\nendpoint_url = http://prof:9000\n"), {}, None, {}),
    ("env-endpoint-beats-profile", "AWS_ENDPOINT_URL beats the profile's endpoint_url",
     cfg("[default]\nendpoint_url = http://prof:9000\n"), {"AWS_ENDPOINT_URL": "http://all:4566"}, None, {}),
    ("services-section", "services = NAME and [services NAME] s3 endpoint_url",
     cfg("[default]\nservices = local\n[services local]\ns3 =\n  endpoint_url = http://svc:9000\n"),
     {}, None, {}),
    ("services-beat-profile-endpoint", "the services section beats the profile's endpoint_url",
     cfg("[default]\nservices = local\nendpoint_url = http://prof:9000\n"
         "[services local]\ns3 =\n  endpoint_url = http://svc:9000\n"), {}, None, {}),
    ("env-beats-services", "AWS_ENDPOINT_URL beats the services section",
     cfg("[default]\nservices = local\n[services local]\ns3 =\n  endpoint_url = http://svc:9000\n"),
     {"AWS_ENDPOINT_URL": "http://all:4566"}, None, {}),
    ("services-other-service", "a services section without s3 leaves the default",
     cfg("[default]\nservices = local\n[services local]\nsts =\n  endpoint_url = http://svc:9000\n"),
     {}, None, {}),
    ("services-missing", "services naming a missing section is an error",
     cfg("[default]\nservices = nosuch\n"), {}, None, {}),
    ("ignore-configured-env", "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true ignores them all",
     cfg("[default]\nendpoint_url = http://prof:9000\n"),
     {"AWS_ENDPOINT_URL_S3": "http://minio:9000", "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "true"}, None, {}),
    ("ignore-configured-profile", "ignore_configured_endpoint_urls = true in the profile",
     cfg("[default]\nendpoint_url = http://prof:9000\nignore_configured_endpoint_urls = true\n"),
     {"AWS_ENDPOINT_URL": "http://all:4566"}, None, {}),
    ("regional-endpoint", "a profile region gives the regional endpoint",
     cfg("[profile dev]\nregion = eu-central-1\n"), {"AWS_PROFILE": "dev"}, None, {}),
]


def clean_environ(home):
    for name in list(os.environ):
        if name.startswith(("AWS_", "BOTO_")):
            del os.environ[name]
    os.environ["HOME"] = home
    os.environ["AWS_EC2_METADATA_DISABLED"] = "true"


def expand(text, home, port):
    import datetime
    import hashlib
    text = text.replace("{home}", home).replace("{port}", str(port))
    # {now+N} / {now-N}: UTC N seconds from now, as the SSO cache writes it
    for m in re.findall(r"\{now([+-]\d+)\}", text):
        at = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=int(m))
        text = text.replace("{now" + m + "}", at.strftime("%Y-%m-%dT%H:%M:%SZ"))
    while "{sha1:" in text:
        at = text.index("{sha1:")
        end = text.index("}", at)
        digest = hashlib.sha1(text[at + 6:end].encode()).hexdigest()
        text = text[:at] + digest + text[end + 1:]
    return text


def run_case(kind, files, env, profile, port):
    with tempfile.TemporaryDirectory() as home:
        for rel, text in files.items():
            path = os.path.join(home, expand(rel, home, port))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as f:
                f.write(expand(text, home, port))
        clean_environ(home)
        for name, value in env.items():
            os.environ[name] = expand(value, home, port)
        # botocore fixes the SSO token cache dir at import time
        cache = os.path.join(home, ".aws", "sso", "cache")
        botocore.credentials.SSOProvider._SSO_TOKEN_CACHE_DIR = cache
        botocore.tokens.SSOTokenProvider._SSO_TOKEN_CACHE_DIR = cache
        try:
            session = botocore.session.Session(profile=profile)
            if kind == "region":
                client = session.create_client("s3")
                return ("client", client.meta.region_name, client.meta.endpoint_url)
            creds = session.get_credentials()
            if creds is None:
                return ("error", "NoCredentials")
            frozen = creds.get_frozen_credentials()
        except Exception as e:  # recorded, not raised
            return ("error", type(e).__name__)
        return ("keys", frozen.access_key, frozen.secret_key, frozen.token)


def lisp(value):
    if value is None:
        return "nil"
    if value is True:
        return "t"
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def write_cases(out, var, kind, cases, port, doc):
    out.write(f"(defparameter {var}\n  '(")
    for i, (name, case_doc, files, env, profile, options) in enumerate(cases):
        result = run_case(kind, files, env, profile, port)
        tag = {"keys": ":keys", "client": ":client", "error": ":error"}[result[0]]
        expect = f"({tag} " + " ".join(lisp(v) for v in result[1:]) + ")"
        files_l = " ".join(f"({lisp(p)} . {lisp(t)})" for p, t in files.items())
        env_l = " ".join(f"({lisp(n)} . {lisp(v)})" for n, v in env.items())
        opts = "".join(f"\n     :{k} {lisp(v)}" for k, v in options.items())
        if i:
            out.write("\n    ")
        out.write(f"(:name {lisp(name)}\n     :doc {lisp(case_doc)}\n"
                  f"     :files ({files_l})\n     :env ({env_l})\n"
                  f"     :profile {lisp(profile)}{opts}\n     :expect {expect})")
    out.write(f")\n  {lisp(doc)})\n\n")


def main(out):
    server = ThreadingHTTPServer(("127.0.0.1", 0), STUB)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    out.write(f";;;; Generated by tests/fixtures/gen-chain.py from botocore {botocore.__version__}.\n")
    out.write(";;;; Do not edit; re-run the generator (see README.md, Test).\n\n")
    out.write("(in-package #:object-store-backend-s3/tests)\n\n")
    write_cases(out, "+botocore-chain-cases+", "credentials", CREDENTIAL_CASES, port,
                "botocore's Session(profile=PROFILE).get_credentials().get_frozen_credentials().")
    write_cases(out, "+botocore-region-cases+", "region", REGION_CASES, port,
                "botocore's Session(profile=PROFILE).create_client(\"s3\") region and endpoint.")
    server.shutdown()


if __name__ == "__main__":
    main(sys.stdout)
