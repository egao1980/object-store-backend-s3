# object-store-backend-s3

S3 / MinIO backend for [`object-store-protocol`](https://github.com/egao1980/object-store-protocol). It builds signed HTTP requests (AWS SigV4) and sends them through [`http-protocol`](https://github.com/egao1980/http-protocol) by default, or through an `http-fn` you inject. The unit tests need no live MinIO. **OCI: 0.6.2.**

SHA-256 and HMAC-SHA256 come from `crypto-protocol`: its built-in code from 0.3.1 on, so no crypto backend is needed (a loaded one, such as `crypto-backend-ironclad`, takes over). UTF-8, hex and RFC 3986 percent-encoding come from `encoding-protocol`, so non-ASCII keys sign and address correctly. S3 XML (ListObjectsV2, multipart) is parsed and written with `xml-protocol`. `~/.aws/credentials` and `~/.aws/config` are read with `cl-stack-config`'s `parse-ini` (0.3.1 or later), which reads them as botocore does (`configparser.RawConfigParser`): comments are whole lines only, so a secret may hold `#` and `;`, and option names are lowercased.

```lisp
(asdf:load-system "object-store-backend-s3")
(asdf:load-system "cl-stack-http")          ; or bind http-protocol:*http-backend* yourself

;; boto3.client("s3") shape: credentials from the environment / ~/.aws
(let ((s3 (object-store-backend-s3:make-s3-backend
           :endpoint "http://127.0.0.1:9000"
           :bucket "my-bucket")))
  (stack-object-store:put-object s3 "a.txt" "hi")
  (stack-object-store:get-object s3 "a.txt")
  (stack-object-store:presign-url s3 "a.txt" :expires 600))
```

## Sending requests

| `:http-fn` | What happens |
|------------|--------------|
| NIL (default) | `send-with-http-protocol` calls `http:request` with the bound `http-protocol:*http-backend*` / `*http-client*`. When no backend is bound and `cl-stack-http` is loaded, it uses `(cl-stack-http:ensure-http-backend)`, its `:auto` order. Without either it signals `object-store-error`. Bodies are kept as S3 stored them (`:decompress nil`), and any status outside 2xx comes back as a response that maps to `object-not-found` (404), `object-precondition-failed` (412) or `object-store-error`. A 3xx is an error too: S3 answers a bucket in another region with `301 PermanentRedirect`, and the message names the endpoint and region S3 sent. |
| a function | Called with the `s3-http-request` (`s3-http-request-method` / `-url` / `-headers` / `-body`), always, whatever else the image loaded. It returns an `http-protocol:http-response`, a list `(status body headers)`, or a plist `(:status … :body … :headers …)`. |

## Credentials (botocore chain)

Explicit `:access-key` / `:secret-key` (+ `:session-token`) win. Otherwise the first request walks `*s3-credential-providers*` (botocore's default chain, in its order) and keeps the result on the backend:

1. `environment-credentials`: `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` (+ `AWS_SESSION_TOKEN`, or the legacy `AWS_SECURITY_TOKEN`). Skipped when the backend has an explicit `:profile`, as `boto3.Session(profile_name=...)` and `aws --profile` skip it. A profile that comes from `AWS_DEFAULT_PROFILE` / `AWS_PROFILE` keeps the environment keys first. A secret without a key id passes to the next provider.
2. `assume-role-credentials`: `role_arn` with `source_profile` or `credential_source` (`Environment`, `EcsContainer`, `Ec2InstanceMetadata`) → STS `AssumeRole`, signed with the source's keys. Sends `role_session_name`, `external_id`, `duration_seconds`; `mfa_serial` signals `s3-mfa-code-required` (restart `use-value` takes the code). Source profiles may assume roles in turn. A loop, a missing source profile or an unknown source is an `s3-credential-config-error`.
3. `web-identity-credentials`: `AWS_WEB_IDENTITY_TOKEN_FILE` + `AWS_ROLE_ARN` (+ `AWS_ROLE_SESSION_NAME`), else `web_identity_token_file` / `role_arn` in the profile → unsigned `AssumeRoleWithWebIdentity` (EKS IRSA). An explicit `:profile` ignores the variables.
4. `sso-credentials`: `sso_account_id` / `sso_role_name` with `sso_start_url` / `sso_region` in the profile, or in the `[sso-session NAME]` it names (`sso_session`). The token is the one `aws sso login` cached in `~/.aws/sso/cache/<sha1>.json`, keyed by the start URL (legacy) or the session name; SHA-1 comes from crypto-protocol 0.8.0. An sso-session token inside `*sso-token-refresh-seconds*` (15 min) of expiry is refreshed through sso-oidc `CreateToken` and the cache file rewritten, owner-only (0600 from create, through a temp file and rename, as botocore; cl-stack-pathlib `write-bytes :mode`); a failed refresh keeps a token that has not expired. Role keys come from `GetRoleCredentials` (`portal.sso.REGION`, or `AWS_ENDPOINT_URL_SSO`; `AWS_ENDPOINT_URL_SSO_OIDC` for sso-oidc) and are refreshed before they expire. No token, an expired or refused one is an `s3-credential-error`; a missing or inconsistent sso-session an `s3-credential-config-error`.
5. `shared-credentials-file-credentials`: `AWS_SHARED_CREDENTIALS_FILE`, else `~/.aws/credentials`, in section `[PROFILE]` as written (`[profile dev]` there is the profile `profile dev`).
6. `credential-process-credentials`: `credential_process`, split as shlex does and run without a shell (process-protocol); its stdout is Version 1 JSON.
7. `config-file-credentials`: `AWS_CONFIG_FILE`, else `~/.aws/config`, in `[profile PROFILE]`; the default profile is `[default]` or `[profile default]` (the later one in the file wins). Section names are split as botocore splits them (`[profile "my dev"]` is `my dev`).
8. `container-credentials`: `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` (on `*container-credentials-host*`, 169.254.170.2) or `AWS_CONTAINER_CREDENTIALS_FULL_URI` (plain http only to loopback or the ECS / EKS hosts), with `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE`, else `AWS_CONTAINER_AUTHORIZATION_TOKEN`, as `Authorization`: ECS task roles, EKS Pod Identity. Three attempts.
9. `instance-metadata-credentials`: IMDSv2 (token PUT, role name, role keys); IMDSv1 when the PUT is refused, unless `AWS_EC2_METADATA_V1_DISABLED`. `AWS_EC2_METADATA_DISABLED=true` skips it. Endpoint, mode, timeout (1 s) and attempts (1) from `AWS_EC2_METADATA_SERVICE_ENDPOINT[_MODE]`, `AWS_METADATA_SERVICE_TIMEOUT`, `AWS_METADATA_SERVICE_NUM_ATTEMPTS` or the profile. No answer passes.

The profile options are botocore's `full_config`: the config file's profile with the credentials file's section of the same name merged over it, so `role_arn`, `credential_process` or `region` may sit in either file.

The container, IMDS and STS requests go through the backend's `:http-fn`, else `send-with-http-protocol`. A configured provider that fails (a 500, a bad JSON body, a non-zero `credential_process`, an STS error) is an `s3-credential-error` naming the provider.

**Refresh.** Keys with an expiry (container, IMDS, STS, `credential_process` with `Expiration`) are refreshed through the same provider, as botocore's `RefreshableCredentials`: within `*advisory-refresh-seconds*` (15 min) of expiry a failed refresh keeps the old keys, within `*mandatory-refresh-seconds*` (10 min) it signals. `s3-backend-credential-expiry` is the expiry in Unix seconds; the clock is datetime-protocol's `*clock*`.

PROFILE is `:profile`, else `AWS_DEFAULT_PROFILE`, else `AWS_PROFILE` (botocore reads `AWS_DEFAULT_PROFILE` first), else `default`. Profile selection matches botocore case by case (`tests/botocore-profile-cases.lisp`):

- A *named* profile (`:profile` or either variable, `default` included) must exist in one of the two files, or the first request signals `s3-profile-not-found` (botocore's `ProfileNotFound`) before any provider runs, so environment keys do not hide a typo in `AWS_PROFILE`. Restart `use-profile` takes another name as the backend's `:profile`.
- A set but empty `AWS_PROFILE` / `AWS_DEFAULT_PROFILE` names the profile `""` (so it fails), and an empty `AWS_CONFIG_FILE` / `AWS_SHARED_CREDENTIALS_FILE` means no such file, as in botocore. The file variables expand `~`, `$VAR` and `${VAR}`.
- Both files are read before the chain, so a broken file signals `cl-stack-config:config-parse-error` even when the environment has keys.
- Each file gives whole credentials: the credentials file's keys win, and a key id there without its secret is an error even when the config file has the secret.

A key id without a secret (or, for explicit `:access-key` / `:secret-key`, the reverse) is an `object-store-error`, and so is finding no credentials at all. Nothing is ever signed as `Credential=NIL`. A session token is sent as the signed `x-amz-security-token` header, or as `X-Amz-Security-Token` in a presigned URL. A provider is a function of the backend that returns `(values access-key secret-key session-token expiry)` (EXPIRY optional, Unix seconds) or NIL; push your own to extend the chain.

## Region and endpoint

- Region: `:region`, else `AWS_REGION`, `AWS_DEFAULT_REGION`, the profile's `region`, `us-east-1`. botocore does not read `AWS_REGION`; this backend reads it first, as other AWS SDKs do.
- Endpoint: `:endpoint`, else `configured-endpoint-url`: `AWS_ENDPOINT_URL_S3`, `AWS_ENDPOINT_URL`, the profile's `services = NAME` section (`[services NAME]` → `s3 =` → `endpoint_url = …`), the profile's `endpoint_url`; none of them with `AWS_IGNORE_CONFIGURED_ENDPOINT_URLS` / `ignore_configured_endpoint_urls` true. Else `default-s3-endpoint`: `https://s3.amazonaws.com` for us-east-1, `https://s3.REGION.amazonaws.com` (`.com.cn` for `cn-*`) otherwise. From 0.4.0 a non-us-east-1 region gets its regional endpoint.
- STS uses the same lookup for `sts` (`AWS_ENDPOINT_URL_STS`, …), else `https://sts.REGION.amazonaws.com`.

## Keys and metadata

- A key is used as given after `/bucket/`: a leading `/` is part of the key, as in S3 (`"/a"` and `"a"` are two objects).
- An empty key, or one with a `.` or `..` segment (`"a/../b"`), signals `object-store-error` before anything is sent.
- `:metadata` `(("color" . "red"))` is sent as `x-amz-meta-color: red` (user metadata), so it can never set another S3 header such as `x-amz-acl`. A name that is not an HTTP token, or a value with a control character (CR, LF, …), signals `object-store-error`. `head-object` returns the `x-amz-meta-*` headers in `object-stat-metadata`, names without the prefix.

## Presigned URLs

`presign-url` signs the query string with `UNSIGNED-PAYLOAD`, as SigV4 requires, and matches the AWS documentation example in the test suite. `:expires` is a whole number of seconds from 1 to 604800 (one week); anything else signals `object-store-error` (0.6.2) instead of giving a URL that S3 refuses.

## API

Testable signing primitives: `canonical-request`, `string-to-sign`, `signature`, `authorization-header`, `sign-s3-request`, `build-s3-request`. The suite has the AWS GET / PUT / ListObjects / presigned-URL vectors. From 0.6.2 also the AWS SigV4 test suite: 27 of its 34 cases, without the seven that need path normalization, which S3 does not do, or a token that the request lacks. White space in header values is collapsed, repeated headers are joined, the query is sorted after encoding.

`s3-backend` slots: `endpoint` `region` `access-key` `secret-key` `session-token` `profile` `bucket` `http-fn`; `s3-backend-credential-expiry`.

## Test

```bash
cl-repo test
```

`tests/botocore-profile-cases.lisp` is botocore's answer for each profile case, generated by `uv run --with botocore python -I tests/fixtures/gen-profiles.py > tests/botocore-profile-cases.lisp`; the suite needs no Python.

`tests/sigv4-cases.lisp` holds the AWS SigV4 test suite (Apache License 2.0, as copied in botocore's `tests/unit/auth/aws4_testsuite`) and botocore's S3 signatures; `tests/fixtures/gen-sigv4.py` makes it.

`tests/botocore-chain-cases.lisp` is botocore's answer for the full chain (container, IMDS, credential_process, assume-role, web identity, SSO) and for region / endpoint, generated by `uv run --with botocore python -I tests/fixtures/gen-chain.py > tests/botocore-chain-cases.lisp`. The generator runs botocore against a local stub server; `tests/chain-stub.lisp` serves the same answers on http-server-protocol (Hunchentoot), with requests through http-backend-async. Nothing reaches AWS. Now: 75 of 75 chain cases (22 of them SSO: legacy and sso-session tokens, CreateToken refresh, expiry, 401, sso-session source_profile) and 22 of 22 region / endpoint cases agree; skipped are two deliberate differences (`AWS_REGION`; STS with no configured region). `{sha1:X}` and `{now±N}` in a case are filled in on both sides.

## License

MIT — see [LICENSE](LICENSE).
