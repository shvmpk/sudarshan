#!/usr/bin/env python3
"""End-to-end real-world verification harness for Sudarshan.

Stages:
  prepare     Render ephemeral docker/.env and hardened Keycloak import realms.
  basic       Run --profile basic, verify isolation, JWT pos/neg matrix, CORS, headers.
  advanced    Run --profile advanced, verify Flyway, RBAC/groups/perms, Identity Admin, audit, metrics.
  enterprise  Run --profile enterprise (internal + opa policy providers), verify multi-tenancy,
              ownership/ABAC, policy lifecycle, OPA, MFA step-up, Prometheus, Grafana, OTLP traces.
  chaos       Stop/start OPA & Redis, revoke sessions & refresh reuse, SQL tamper audit chain,
              restart persistence, and leak scan across logs/exports/metrics.
  load        Run k6 load baseline (scripts/load-test.js) at 10 / 50 / 100 VUs.
  cleanup     Tear down Compose stacks/volumes and delete ephemeral runtime files (keeps root .env).
  all         Run basic -> advanced -> enterprise -> chaos -> load -> cleanup.

All credentials are generated dynamically with CSPRNG and never printed or hardcoded.
Explicitly excluded: external login broker test (per user request) and native amd64 CI.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import http.client
import html.parser
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DOCKER_DIR = REPO_ROOT / "docker"
COMPOSE_FILE = DOCKER_DIR / "docker-compose.yml"
ENV_FILE = DOCKER_DIR / ".env"
KEYCLOAK_IMPORT_DIR = DOCKER_DIR / "keycloak" / "import"
PROM_TOKEN_FILE = DOCKER_DIR / "prometheus" / "bearer_token"
STATE_FILE = DOCKER_DIR / ".e2e-state.json"

REALM = "sudarshan-e2e"
OTHER_REALM = "other-e2e"
KC_PUBLIC_HOST = "keycloak:8080"
KC_ISSUER = f"http://{KC_PUBLIC_HOST}/realms/{REALM}"
APP_HOST = "127.0.0.1"
APP_PORT = 8080
APP_BASE = f"http://{APP_HOST}:{APP_PORT}"
KC_TCP_HOST = "127.0.0.1"
KC_TCP_PORT = 8081
OPA_BASE = "http://127.0.0.1:8181"
PROM_BASE = "http://127.0.0.1:9090"
GRAFANA_BASE = "http://127.0.0.1:3001"
ALLOWED_ORIGIN = "http://localhost:3000"
BLOCKED_ORIGIN = "https://evil.example.test"
REDIRECT_URI = "http://localhost:3000/callback"
PROJECT_NAME = "sudarshan-e2e"
NETWORK_NAME = f"{PROJECT_NAME}_default"

RESULTS: list[dict[str, Any]] = []
SECRET_CANARIES: list[str] = []


def log(msg: str) -> None:
    print(f"[e2e] {msg}", flush=True)


def record(stage: str, name: str, passed: bool, detail: str = "") -> None:
    RESULTS.append({"stage": stage, "name": name, "passed": passed, "detail": detail})
    status = "PASS" if passed else "FAIL"
    suffix = f" ({detail})" if detail else ""
    print(f"  [{status}] {stage}: {name}{suffix}", flush=True)
    if not passed:
        raise AssertionError(f"{stage}: {name} failed: {detail}")


def check(stage: str, name: str, condition: bool, detail: str = "") -> None:
    record(stage, name, bool(condition), detail)


def run_cmd(cmd: list[str], *, env: dict[str, str] | None = None, check_rc: bool = True,
            capture: bool = True, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        cmd,
        cwd=str(REPO_ROOT),
        env=env,
        check=False,
        text=True,
        input=input_text,
        capture_output=capture,
    )
    if check_rc and proc.returncode != 0:
        if capture:
            tail_out = (proc.stdout or "")[-2000:]
            tail_err = (proc.stderr or "")[-2000:]
            if tail_out:
                print(f"[cmd stdout tail]\n{tail_out}", file=sys.stderr, flush=True)
            if tail_err:
                print(f"[cmd stderr tail]\n{tail_err}", file=sys.stderr, flush=True)
        raise subprocess.CalledProcessError(proc.returncode, cmd, proc.stdout, proc.stderr)
    return proc


def compose_cmd(profile: str, *args: str, extra_env: dict[str, str] | None = None,
                check_rc: bool = True) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    cmd = [
        "docker", "compose",
        "-p", PROJECT_NAME,
        "-f", str(COMPOSE_FILE),
        "--env-file", str(ENV_FILE),
        "--profile", profile,
        *args,
    ]
    return run_cmd(cmd, env=env, check_rc=check_rc)


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(segment: str) -> bytes:
    pad = "=" * ((4 - len(segment) % 4) % 4)
    return base64.urlsafe_b64decode(segment + pad)


def decode_jwt_parts(token: str) -> tuple[dict[str, Any], dict[str, Any], str]:
    header, payload, sig = token.split(".")
    return json.loads(b64url_decode(header)), json.loads(b64url_decode(payload)), sig


def rand_secret(nbytes: int = 24) -> str:
    return secrets.token_urlsafe(nbytes)


def generate_state() -> dict[str, Any]:
    if STATE_FILE.exists():
        data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        register_canaries(data)
        return data
    pw_suffix = rand_secret(12)
    data = {
        "keycloak_admin": "kc-e2e-admin",
        "keycloak_admin_password": rand_secret(20),
        "postgres_db": "sudarshan",
        "postgres_user": "sudarshan_e2e",
        "postgres_password": rand_secret(20),
        "redis_password": rand_secret(20),
        "grafana_admin_user": "gf-e2e-admin",
        "grafana_admin_password": rand_secret(20),
        "service_client_secret": rand_secret(24),
        "admin_client_secret": rand_secret(24),
        "users": {
            "alice-admin": f"Aa1!{pw_suffix}a",
            "bob-manager": f"Bb1!{pw_suffix}b",
            "carol-viewer": f"Cc1!{pw_suffix}c",
            "dave-tenant-b": f"Dd1!{pw_suffix}d",
            "eve-platform": f"Ee1!{pw_suffix}e",
            "frank-no-role": f"Ff1!{pw_suffix}f",
            "mallory-other": f"Mm1!{pw_suffix}m",
        },
        "temp_user_password": f"Tt1!{rand_secret(12)}",
        "leak_sentinel": f"SECRET_SENTINEL_{rand_secret(12)}",
    }
    STATE_FILE.write_text(json.dumps(data), encoding="utf-8")
    os.chmod(STATE_FILE, 0o600)
    register_canaries(data)
    return data


def register_canaries(state: dict[str, Any]) -> None:
    SECRET_CANARIES.clear()
    for key in (
        "keycloak_admin_password",
        "postgres_password",
        "redis_password",
        "grafana_admin_password",
        "service_client_secret",
        "admin_client_secret",
        "temp_user_password",
        "leak_sentinel",
    ):
        val = state.get(key)
        if val:
            SECRET_CANARIES.append(str(val))
    for val in state.get("users", {}).values():
        SECRET_CANARIES.append(str(val))


def write_env_file(state: dict[str, Any], profile: str, policy_provider: str = "opa",
                   otel_endpoint: str = "http://localhost:4318/v1/traces") -> None:
    lines = [
        f"SUDARSHAN_PROFILE={profile}",
        f"POLICY_PROVIDER={policy_provider}",
        f"KEYCLOAK_ADMIN={state['keycloak_admin']}",
        f"KEYCLOAK_ADMIN_PASSWORD={state['keycloak_admin_password']}",
        f"KEYCLOAK_PUBLIC_URL=http://{KC_PUBLIC_HOST}",
        f"KEYCLOAK_REALM={REALM}",
        "KEYCLOAK_CLIENT_ID=sudarshan-api",
        "KEYCLOAK_ADMIN_CLIENT_ID=sudarshan-admin",
        f"KEYCLOAK_ADMIN_CLIENT_SECRET={state['admin_client_secret']}",
        f"POSTGRES_DB={state['postgres_db']}",
        f"POSTGRES_USER={state['postgres_user']}",
        f"POSTGRES_PASSWORD={state['postgres_password']}",
        f"REDIS_PASSWORD={state['redis_password']}",
        f"GRAFANA_ADMIN_USER={state['grafana_admin_user']}",
        f"GRAFANA_ADMIN_PASSWORD={state['grafana_admin_password']}",
        f"OTEL_EXPORTER_OTLP_ENDPOINT={otel_endpoint}",
        f"CORS_ALLOWED_ORIGIN={ALLOWED_ORIGIN}",
    ]
    ENV_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.chmod(ENV_FILE, 0o600)


def attr_mapper(name: str, claim: str, user_attr: str, multivalued: bool = False,
                json_type: str = "String") -> dict[str, Any]:
    return {
        "name": name,
        "protocol": "openid-connect",
        "protocolMapper": "oidc-usermodel-attribute-mapper",
        "consentRequired": False,
        "config": {
            "user.attribute": user_attr,
            "claim.name": claim,
            "jsonType.label": json_type,
            "id.token.claim": "false",
            "access.token.claim": "true",
            "userinfo.token.claim": "true",
            "multivalued": "true" if multivalued else "false",
        },
    }


def hardcoded_mapper(name: str, claim: str, value: str, json_type: str = "String",
                     access_only: bool = True) -> dict[str, Any]:
    return {
        "name": name,
        "protocol": "openid-connect",
        "protocolMapper": "oidc-hardcoded-claim-mapper",
        "consentRequired": False,
        "config": {
            "claim.name": claim,
            "claim.value": value,
            "jsonType.label": json_type,
            "id.token.claim": "false" if access_only else "true",
            "access.token.claim": "true",
            "userinfo.token.claim": "false" if access_only else "true",
        },
    }


def common_user_mappers(include_api_audience: bool = True, acr: str = "urn:pwd:loa1",
                        amr_json: str = '["pwd"]', stale_auth_time: int | None = None) -> list[dict[str, Any]]:
    mappers: list[dict[str, Any]] = []
    if include_api_audience:
        mappers.append({
            "name": "api-audience",
            "protocol": "openid-connect",
            "protocolMapper": "oidc-audience-mapper",
            "consentRequired": False,
            "config": {
                "included.client.audience": "sudarshan-api",
                "id.token.claim": "false",
                "access.token.claim": "true",
            },
        })
    mappers.extend([
        {
            "name": "groups",
            "protocol": "openid-connect",
            "protocolMapper": "oidc-group-membership-mapper",
            "consentRequired": False,
            "config": {
                "claim.name": "groups",
                "full.path": "true",
                "id.token.claim": "true",
                "access.token.claim": "true",
                "userinfo.token.claim": "true",
            },
        },
        {
            "name": "realm-roles",
            "protocol": "openid-connect",
            "protocolMapper": "oidc-usermodel-realm-role-mapper",
            "consentRequired": False,
            "config": {
                "multivalued": "true",
                "id.token.claim": "true",
                "access.token.claim": "true",
                "claim.name": "realm_access.roles",
                "jsonType.label": "String",
            },
        },
        {
            "name": "api-client-roles",
            "protocol": "openid-connect",
            "protocolMapper": "oidc-usermodel-client-role-mapper",
            "consentRequired": False,
            "config": {
                "multivalued": "true",
                "id.token.claim": "true",
                "access.token.claim": "true",
                "claim.name": "resource_access.${client_id}.roles",
                "jsonType.label": "String",
                "usermodel.clientRoleMapping.clientId": "sudarshan-api",
            },
        },
        attr_mapper("tenant-id", "tenant_id", "tenant_id"),
        attr_mapper("authorized-tenants", "authorized_tenants", "authorized_tenants", multivalued=True),
        attr_mapper("department", "department", "department"),
        attr_mapper("organization", "organization", "organization"),
        attr_mapper("designation", "designation", "designation"),
        hardcoded_mapper("mfa-acr", "acr", acr),
        hardcoded_mapper("mfa-amr", "amr", amr_json, json_type="JSON"),
    ])
    if stale_auth_time is not None:
        mappers.append(hardcoded_mapper("stale-auth-time", "auth_time", str(stale_auth_time), json_type="long"))
    return mappers


def pkce_client(client_id: str, mappers: list[dict[str, Any]], access_token_lifespan: int | None = None) -> dict[str, Any]:
    attrs: dict[str, str] = {"pkce.code.challenge.method": "S256"}
    if access_token_lifespan is not None:
        attrs["access.token.lifespan"] = str(access_token_lifespan)
    return {
        "clientId": client_id,
        "enabled": True,
        "protocol": "openid-connect",
        "publicClient": True,
        "standardFlowEnabled": True,
        "implicitFlowEnabled": False,
        "directAccessGrantsEnabled": False,
        "serviceAccountsEnabled": False,
        "fullScopeAllowed": False,
        "redirectUris": [REDIRECT_URI],
        "webOrigins": [ALLOWED_ORIGIN],
        "attributes": attrs,
        "defaultClientScopes": ["basic", "web-origins", "profile", "email"],
        "protocolMappers": mappers,
    }


def user_entry(username: str, password: str, email: str, tenant_id: str, department: str,
               organization: str, designation: str, roles: list[str], groups: list[str]) -> dict[str, Any]:
    return {
        "username": username,
        "enabled": True,
        "emailVerified": True,
        "email": email,
        "firstName": username.split("-")[0].capitalize(),
        "lastName": "E2E",
        "credentials": [{"type": "password", "value": password, "temporary": False}],
        "attributes": {
            "tenant_id": [tenant_id],
            "authorized_tenants": [tenant_id],
            "department": [department],
            "organization": [organization],
            "designation": [designation],
        },
        "realmRoles": roles,
        "groups": groups,
    }


def render_realms(state: dict[str, Any]) -> None:
    KEYCLOAK_IMPORT_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(KEYCLOAK_IMPORT_DIR, 0o755)
    user_profile = {
        "attributes": [
            {"name": "username", "displayName": "${username}", "validations": {"length": {"min": 3, "max": 255}},
             "permissions": {"view": ["admin", "user"], "edit": ["admin", "user"]}},
            {"name": "email", "displayName": "${email}", "validations": {"email": {}},
             "permissions": {"view": ["admin", "user"], "edit": ["admin", "user"]}},
            {"name": "firstName", "displayName": "${firstName}",
             "permissions": {"view": ["admin", "user"], "edit": ["admin", "user"]}},
            {"name": "lastName", "displayName": "${lastName}",
             "permissions": {"view": ["admin", "user"], "edit": ["admin", "user"]}},
            {"name": "tenant_id", "permissions": {"view": ["admin", "user"], "edit": ["admin"]}},
            {"name": "authorized_tenants", "multivalued": True,
             "permissions": {"view": ["admin", "user"], "edit": ["admin"]}},
            {"name": "department", "permissions": {"view": ["admin", "user"], "edit": ["admin"]}},
            {"name": "organization", "permissions": {"view": ["admin", "user"], "edit": ["admin"]}},
            {"name": "designation", "permissions": {"view": ["admin", "user"], "edit": ["admin"]}},
        ],
        "unmanagedAttributePolicy": "ENABLED",
    }
    users_pw = state["users"]
    main_realm = {
        "realm": REALM,
        "enabled": True,
        "sslRequired": "none",  # Local loopback Compose verification only.
        "registrationAllowed": False,
        "loginWithEmailAllowed": True,
        "duplicateEmailsAllowed": False,
        "resetPasswordAllowed": False,
        "editUsernameAllowed": False,
        "accessTokenLifespan": 300,
        "ssoSessionIdleTimeout": 1800,
        "ssoSessionMaxLifespan": 36000,
        "revokeRefreshToken": True,
        "refreshTokenMaxReuse": 0,
        "components": {
            "org.keycloak.userprofile.UserProfileProvider": [
                {
                    "name": "declarative-user-profile",
                    "providerId": "declarative-user-profile",
                    "config": {
                        "kc.user.profile.config": [json.dumps(user_profile)],
                    },
                }
            ]
        },
        "roles": {
            "realm": [
                {"name": "ADMIN", "description": "Tenant/domain administrator"},
                {"name": "MANAGER", "description": "Department manager"},
                {"name": "VIEWER", "description": "Read-only viewer"},
                {"name": "PLATFORM_ADMIN", "description": "Platform-wide administrator"},
            ]
        },
        "groups": [
            {"name": "FINANCE", "path": "/FINANCE", "subGroups": [{"name": "PAYROLL", "path": "/FINANCE/PAYROLL"}]},
            {"name": "HR", "path": "/HR"},
        ],
        "clients": [
            {
                "clientId": "sudarshan-api",
                "name": "Sudarshan Resource Server API",
                "enabled": True,
                "protocol": "openid-connect",
                "bearerOnly": True,
                "publicClient": False,
                "standardFlowEnabled": False,
                "implicitFlowEnabled": False,
                "directAccessGrantsEnabled": False,
                "serviceAccountsEnabled": False,
                "fullScopeAllowed": False,
            },
            pkce_client("sudarshan-pkce", common_user_mappers(True, "urn:pwd:loa1", '["pwd"]')),
            pkce_client("sudarshan-mfa-pkce", common_user_mappers(True, "urn:mfa:loa2", '["pwd","otp"]')),
            pkce_client("sudarshan-mfa-stale-pkce",
                        common_user_mappers(True, "urn:mfa:loa2", '["pwd","otp"]', stale_auth_time=1000000000)),
            pkce_client("sudarshan-wrong-aud", common_user_mappers(False, "urn:pwd:loa1", '["pwd"]')),
            pkce_client("sudarshan-short-ttl", common_user_mappers(True, "urn:pwd:loa1", '["pwd"]'),
                        access_token_lifespan=2),
            {
                "clientId": "sudarshan-service",
                "enabled": True,
                "protocol": "openid-connect",
                "publicClient": False,
                "clientAuthenticatorType": "client-secret",
                "secret": state["service_client_secret"],
                "standardFlowEnabled": False,
                "implicitFlowEnabled": False,
                "directAccessGrantsEnabled": False,
                "serviceAccountsEnabled": True,
                "fullScopeAllowed": False,
                "protocolMappers": [
                    {
                        "name": "service-api-audience",
                        "protocol": "openid-connect",
                        "protocolMapper": "oidc-audience-mapper",
                        "consentRequired": False,
                        "config": {
                            "included.client.audience": "sudarshan-api",
                            "id.token.claim": "false",
                            "access.token.claim": "true",
                        },
                    },
                    hardcoded_mapper("service-tenant", "tenant_id", "platform-ops"),
                ],
            },
            {
                "clientId": "sudarshan-admin",
                "enabled": True,
                "protocol": "openid-connect",
                "publicClient": False,
                "clientAuthenticatorType": "client-secret",
                "secret": state["admin_client_secret"],
                "standardFlowEnabled": False,
                "implicitFlowEnabled": False,
                "directAccessGrantsEnabled": False,
                "serviceAccountsEnabled": True,
                "fullScopeAllowed": True,
                "defaultClientScopes": [
                    "web-origins", "acr", "profile", "roles", "email", "kc-admin-api"
                ],
                "optionalClientScopes": ["address", "phone", "offline_access", "microprofile-jwt"],
            },
        ],
        "scopeMappings": [
            {"client": "sudarshan-pkce", "roles": ["ADMIN", "MANAGER", "VIEWER", "PLATFORM_ADMIN"]},
            {"client": "sudarshan-mfa-pkce", "roles": ["ADMIN", "MANAGER", "VIEWER", "PLATFORM_ADMIN"]},
            {"client": "sudarshan-mfa-stale-pkce", "roles": ["ADMIN", "MANAGER", "VIEWER", "PLATFORM_ADMIN"]},
            {"client": "sudarshan-short-ttl", "roles": ["ADMIN", "MANAGER", "VIEWER", "PLATFORM_ADMIN"]},
            {"client": "sudarshan-service", "roles": ["VIEWER"]},
        ],
        "users": [
            user_entry("alice-admin", users_pw["alice-admin"], "alice@tenant-a.test",
                       "tenant-a", "finance", "acme", "director", ["ADMIN"], ["/FINANCE/PAYROLL"]),
            user_entry("bob-manager", users_pw["bob-manager"], "bob@tenant-a.test",
                       "tenant-a", "finance", "acme", "manager", ["MANAGER"], ["/FINANCE/PAYROLL"]),
            user_entry("carol-viewer", users_pw["carol-viewer"], "carol@tenant-a.test",
                       "tenant-a", "hr", "acme", "analyst", ["VIEWER"], ["/HR"]),
            user_entry("dave-tenant-b", users_pw["dave-tenant-b"], "dave@tenant-b.test",
                       "tenant-b", "operations", "beta", "director", ["ADMIN"], ["/HR"]),
            user_entry("eve-platform", users_pw["eve-platform"], "eve@platform.test",
                       "platform-ops", "platform", "sudarshan", "sre", ["ADMIN", "PLATFORM_ADMIN"], ["/FINANCE"]),
            user_entry("frank-no-role", users_pw["frank-no-role"], "frank@tenant-a.test",
                       "tenant-a", "none", "acme", "guest", [], []),
            {
                "username": "service-account-sudarshan-admin",
                "enabled": True,
                "serviceAccountClientId": "sudarshan-admin",
                "clientRoles": {
                    "realm-management": [
                        "manage-users", "view-users", "query-users", "query-groups",
                        "manage-realm", "manage-clients", "manage-groups", "view-realm",
                        "view-clients", "query-clients", "query-realms",
                    ]
                },
            },
            {
                "username": "service-account-sudarshan-service",
                "enabled": True,
                "serviceAccountClientId": "sudarshan-service",
                "realmRoles": ["VIEWER"],
                "attributes": {
                    "tenant_id": ["platform-ops"],
                    "authorized_tenants": ["platform-ops"],
                },
            },
        ],
    }

    other_realm = {
        "realm": OTHER_REALM,
        "enabled": True,
        "sslRequired": "none",
        "accessTokenLifespan": 300,
        "clients": [
            {
                "clientId": "sudarshan-api",
                "enabled": True,
                "protocol": "openid-connect",
                "bearerOnly": True,
                "publicClient": False,
                "standardFlowEnabled": False,
                "directAccessGrantsEnabled": False,
                "fullScopeAllowed": False,
            },
            pkce_client("other-pkce", [
                {
                    "name": "api-audience",
                    "protocol": "openid-connect",
                    "protocolMapper": "oidc-audience-mapper",
                    "consentRequired": False,
                    "config": {
                        "included.client.audience": "sudarshan-api",
                        "id.token.claim": "false",
                        "access.token.claim": "true",
                    },
                }
            ]),
        ],
        "roles": {
            "realm": [
                {"name": "ADMIN", "description": "Attacker realm role"},
            ]
        },
        "users": [
            user_entry("mallory-other", users_pw["mallory-other"], "mallory@other.test",
                       "tenant-a", "external", "other", "attacker", ["ADMIN"], []),
        ],
    }

    for filename, payload in ((f"{REALM}-realm.json", main_realm), (f"{OTHER_REALM}-realm.json", other_realm)):
        path = KEYCLOAK_IMPORT_DIR / filename
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        # Keycloak container runs as uid 1000 and must read mounted import files.
        os.chmod(path, 0o644)


class _FormParser(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.action: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "form" and self.action is None:
            for k, v in attrs:
                if k == "action" and v:
                    self.action = v


def kc_request(method: str, path: str, body: str | None = None,
               headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], str]:
    conn = http.client.HTTPConnection(KC_TCP_HOST, KC_TCP_PORT, timeout=15)
    req_headers = {"Host": KC_PUBLIC_HOST}
    if headers:
        req_headers.update(headers)
    try:
        conn.request(method, path, body=body, headers=req_headers)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, raw
    finally:
        conn.close()


def kc_pkce_login(username: str, password: str, client_id: str = "sudarshan-pkce",
                  realm: str = REALM, scope: str = "openid profile email") -> dict[str, Any]:
    verifier = b64url(secrets.token_bytes(32))
    challenge = b64url(hashlib.sha256(verifier.encode("ascii")).digest())
    nonce = rand_secret(12)
    auth_qs = urllib.parse.urlencode({
        "client_id": client_id,
        "redirect_uri": REDIRECT_URI,
        "response_type": "code",
        "scope": scope,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "nonce": nonce,
    })
    # Gather cookies from Set-Cookie headers using raw HTTPResponse for multi-cookie safety.
    conn = http.client.HTTPConnection(KC_TCP_HOST, KC_TCP_PORT, timeout=15)
    try:
        conn.request("GET", f"/realms/{realm}/protocol/openid-connect/auth?{auth_qs}",
                     headers={"Host": KC_PUBLIC_HOST})
        resp = conn.getresponse()
        status = resp.status
        html_body = resp.read().decode("utf-8", errors="replace")
        cookies = [v.split(";", 1)[0] for k, v in resp.getheaders() if k.lower() == "set-cookie"]
    finally:
        conn.close()
    if status != 200:
        raise RuntimeError(f"Keycloak auth GET returned {status} for {client_id}/{realm}")

    parser = _FormParser()
    parser.feed(html_body)
    if not parser.action:
        raise RuntimeError(f"Could not locate Keycloak login form for {client_id}/{realm}")
    action_url = urllib.parse.urlparse(parser.action)
    action_path = action_url.path + (f"?{action_url.query}" if action_url.query else "")
    form = urllib.parse.urlencode({"username": username, "password": password, "credentialId": ""})
    status, hdrs, resp_body = kc_request(
        "POST",
        action_path,
        body=form,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Cookie": "; ".join(cookies),
        },
    )
    if status not in (302, 303) or "location" not in hdrs:
        raise RuntimeError(f"Keycloak login POST failed status={status} for user={username}")
    loc = urllib.parse.urlparse(hdrs["location"])
    code = urllib.parse.parse_qs(loc.query).get("code", [None])[0]
    if not code:
        raise RuntimeError(f"Keycloak redirect missing code for user={username}")
    token_form = urllib.parse.urlencode({
        "grant_type": "authorization_code",
        "client_id": client_id,
        "code": code,
        "redirect_uri": REDIRECT_URI,
        "code_verifier": verifier,
    })
    tstatus, _, tbody = kc_request(
        "POST",
        f"/realms/{realm}/protocol/openid-connect/token",
        body=token_form,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    if tstatus != 200:
        raise RuntimeError(f"Keycloak token exchange failed status={tstatus}")
    return json.loads(tbody)


def kc_client_credentials(client_id: str, client_secret: str) -> dict[str, Any]:
    form = urllib.parse.urlencode({
        "grant_type": "client_credentials",
        "client_id": client_id,
        "client_secret": client_secret,
    })
    status, _, body = kc_request(
        "POST",
        f"/realms/{REALM}/protocol/openid-connect/token",
        body=form,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    if status != 200:
        raise RuntimeError(f"Client credentials token failed for {client_id}: status={status}")
    return json.loads(body)


def kc_refresh(refresh_token: str, client_id: str = "sudarshan-pkce") -> tuple[int, str]:
    form = urllib.parse.urlencode({
        "grant_type": "refresh_token",
        "client_id": client_id,
        "refresh_token": refresh_token,
    })
    status, _, body = kc_request(
        "POST",
        f"/realms/{REALM}/protocol/openid-connect/token",
        body=form,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    return status, body


def kc_logout(refresh_token: str, client_id: str = "sudarshan-pkce") -> int:
    form = urllib.parse.urlencode({
        "client_id": client_id,
        "refresh_token": refresh_token,
    })
    status, _, _ = kc_request(
        "POST",
        f"/realms/{REALM}/protocol/openid-connect/logout",
        body=form,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    return status


def http_req(url: str, method: str = "GET", headers: dict[str, str] | None = None,
             body: Any = None, timeout: int = 15) -> tuple[int, dict[str, str], str]:
    parsed = urllib.parse.urlparse(url)
    conn_cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    conn = conn_cls(parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80), timeout=timeout)
    path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
    hdrs = dict(headers or {})
    data: bytes | None = None
    if body is not None:
        if isinstance(body, (dict, list)):
            data = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        elif isinstance(body, str):
            data = body.encode("utf-8")
        else:
            data = body
    try:
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_hdrs, raw
    finally:
        conn.close()


def bearer(token: str, extra: dict[str, str] | None = None) -> dict[str, str]:
    h = {"Authorization": f"Bearer {token}"}
    if extra:
        h.update(extra)
    return h


def wait_for_http(url: str, expected_substr: str = "", timeout_s: int = 120,
                  headers: dict[str, str] | None = None) -> None:
    deadline = time.time() + timeout_s
    last_err = ""
    while time.time() < deadline:
        try:
            st, _, body = http_req(url, headers=headers, timeout=5)
            if st == 200 and (not expected_substr or expected_substr in body):
                return
            last_err = f"status={st}"
        except Exception as exc:  # noqa: BLE001
            last_err = str(exc)
        time.sleep(2)
    raise RuntimeError(f"Timed out waiting for {url} ({last_err})")


def wait_for_keycloak(timeout_s: int = 120) -> None:
    deadline = time.time() + timeout_s
    last_err = ""
    while time.time() < deadline:
        try:
            st, _, body = kc_request("GET", f"/realms/{REALM}/.well-known/openid-configuration")
            if st == 200 and KC_ISSUER in body:
                return
            last_err = f"status={st}"
        except Exception as exc:  # noqa: BLE001
            last_err = str(exc)
        time.sleep(2)
    raise RuntimeError(f"Timed out waiting for Keycloak realm {REALM} ({last_err})")


def ensure_prom_token(state: dict[str, Any]) -> str:
    tok = kc_client_credentials("sudarshan-service", state["service_client_secret"])["access_token"]
    PROM_TOKEN_FILE.parent.mkdir(parents=True, exist_ok=True)
    PROM_TOKEN_FILE.write_text(tok, encoding="utf-8")
    os.chmod(PROM_TOKEN_FILE, 0o644)
    return tok


def running_services(profile: str) -> set[str]:
    proc = compose_cmd(profile, "ps", "--services", "--status", "running")
    return {line.strip() for line in proc.stdout.splitlines() if line.strip()}


def psql_query(state: dict[str, Any], sql: str) -> str:
    proc = run_cmd([
        "docker", "compose", "-p", PROJECT_NAME, "-f", str(COMPOSE_FILE), "--env-file", str(ENV_FILE),
        "exec", "-T", "postgres",
        "psql", "-U", state["postgres_user"], "-d", state["postgres_db"], "-tAc", sql,
    ])
    return proc.stdout.strip()


def sign_rs256_with_ephemeral_key(header: dict[str, Any], payload: dict[str, Any]) -> str:
    with tempfile.TemporaryDirectory() as tmp:
        key_path = Path(tmp) / "attacker.pem"
        run_cmd(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
                 "-out", str(key_path)])
        signing_input = f"{b64url(json.dumps(header).encode())}.{b64url(json.dumps(payload).encode())}"
        sig_proc = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", str(key_path)],
            input=signing_input.encode("ascii"),
            capture_output=True,
            check=True,
        )
        return f"{signing_input}.{b64url(sig_proc.stdout)}"


def start_otel_sink() -> None:
    stop_otel_sink()
    script = (
        "const http=require('http');"
        "const chunks=[];"
        "http.createServer((req,res)=>{"
        "let b=[];req.on('data',c=>b.push(c));"
        "req.on('end',()=>{"
        "const buf=Buffer.concat(b);"
        "if(req.url==='/stats'){res.writeHead(200,{'Content-Type':'application/json'});"
        "res.end(JSON.stringify({count:chunks.length,bytes:chunks.reduce((a,x)=>a+x.length,0),"
        "printable:chunks.map(x=>x.toString('latin1').replace(/[^\\x20-\\x7E]/g,' ')).join(' ')}));return;}"
        "chunks.push(buf);if(chunks.length>200)chunks.shift();"
        "res.writeHead(200,{'Content-Type':'application/json'});res.end('{}');"
        "});}).listen(4318,'0.0.0.0',()=>console.log('otel-sink-ready'));"
    )
    run_cmd([
        "docker", "run", "-d", "--name", "sudarshan-otel-sink",
        "--network", NETWORK_NAME,
        "--network-alias", "otel-sink",
        "-p", "14318:4318",
        "node:24-alpine", "node", "-e", script,
    ])
    wait_for_http("http://127.0.0.1:14318/stats", '"count":', timeout_s=20)


def stop_otel_sink() -> None:
    run_cmd(["docker", "rm", "-f", "sudarshan-otel-sink"], check_rc=False)


def assert_no_leaks(stage: str, label: str, text: str) -> None:
    lower = text.lower()
    for sentinel in SECRET_CANARIES:
        if sentinel and sentinel in text:
            record(stage, f"no-secret-leak:{label}", False, "matched runtime secret canary")
    bad_markers = [
        "exception in thread",
        "caused by: java.",
        "org.springframework.security.",
        "\tat com.shvmpk.",
        "-----begin private key-----",
    ]
    for marker in bad_markers:
        if marker in lower:
            record(stage, f"no-stacktrace-leak:{label}", False, f"found marker '{marker}'")


def assert_safe_error_json(stage: str, label: str, status: int, body: str,
                           expected_status: int, expected_code: str | None = None) -> None:
    check(stage, f"{label} status={expected_status}", status == expected_status, f"got {status}")
    data = json.loads(body)
    for key in ("timestamp", "status", "error", "message", "path", "correlationId"):
        check(stage, f"{label} schema has {key}", key in data, f"keys={sorted(data.keys())}")
    if expected_code:
        check(stage, f"{label} error={expected_code}", data.get("error") == expected_code,
              f"got {data.get('error')}")
    assert_no_leaks(stage, label, body)


def stage_prepare(state: dict[str, Any]) -> None:
    log("Preparing ephemeral Keycloak realms and .env...")
    render_realms(state)
    # Create placeholder bearer_token file so Docker never mounts a directory if enterprise starts.
    PROM_TOKEN_FILE.parent.mkdir(parents=True, exist_ok=True)
    if not PROM_TOKEN_FILE.exists():
        PROM_TOKEN_FILE.write_text("", encoding="utf-8")
        os.chmod(PROM_TOKEN_FILE, 0o644)
    write_env_file(state, "basic", "opa")
    for prof in ("basic", "advanced", "enterprise"):
        compose_cmd(prof, "config", "--quiet")
    check("prepare", "compose-config-valid-all-profiles", True)


def stage_basic(state: dict[str, Any]) -> None:
    log("=== STAGE 2: BASIC PROFILE ===")
    write_env_file(state, "basic", "opa")
    # Tear down any higher profile services left running.
    compose_cmd("enterprise", "down", "--remove-orphans", check_rc=False)
    compose_cmd("basic", "up", "-d", "--build")
    wait_for_keycloak()
    wait_for_http(f"{APP_BASE}/actuator/health", '"status":"UP"')

    svcs = running_services("basic")
    check("basic", "only-keycloak-and-sample-app-running", svcs == {"keycloak", "sample-app"}, f"got {sorted(svcs)}")

    st, hdrs, body = http_req(f"{APP_BASE}/api/public/info")
    check("basic", "public-endpoint-200", st == 200 and "ok" in body, f"status={st}")
    check("basic", "header-x-content-type-options", hdrs.get("x-content-type-options") == "nosniff",
          hdrs.get("x-content-type-options", ""))
    check("basic", "header-x-frame-options", hdrs.get("x-frame-options") == "DENY",
          hdrs.get("x-frame-options", ""))
    check("basic", "header-cache-control-no-store", "no-store" in hdrs.get("cache-control", ""),
          hdrs.get("cache-control", ""))

    # Missing Bearer token on /api/me -> 401 safe JSON
    st, _, body = http_req(f"{APP_BASE}/api/me")
    assert_safe_error_json("basic", "unauthenticated-me", st, body, 401)

    # Valid PKCE token (and mint short-TTL token early so skew window elapses while other checks run)
    exp_tok = kc_pkce_login("alice-admin", state["users"]["alice-admin"],
                            client_id="sudarshan-short-ttl")["access_token"]
    exp_wait_until = decode_jwt_parts(exp_tok)[1]["exp"] + 33
    tok_bundle = kc_pkce_login("alice-admin", state["users"]["alice-admin"])
    access_tok = tok_bundle["access_token"]
    id_tok = tok_bundle["id_token"]
    _, claims, _ = decode_jwt_parts(access_tok)
    check("basic", "pkce-iss-strict-match", claims.get("iss") == KC_ISSUER, f"iss={claims.get('iss')}")
    st, _, body = http_req(f"{APP_BASE}/api/me", headers=bearer(access_tok))
    check("basic", "valid-pkce-token-200", st == 200 and "ADMIN" in body and "/FINANCE/PAYROLL" in body,
          f"status={st} body={body}")

    # Valid confidential service-account client_credentials token
    svc_tok = kc_client_credentials("sudarshan-service", state["service_client_secret"])["access_token"]
    st, _, body = http_req(f"{APP_BASE}/api/me", headers=bearer(svc_tok))
    check("basic", "valid-service-token-200", st == 200, f"status={st}")

    # Negative JWT matrix
    # 1. Tampered signature
    h_seg, p_seg, s_seg = access_tok.split(".")
    bad_sig = ("A" if s_seg[0] != "A" else "B") + s_seg[1:]
    st, _, body = http_req(f"{APP_BASE}/api/me", headers=bearer(f"{h_seg}.{p_seg}.{bad_sig}"))
    assert_safe_error_json("basic", "jwt-tampered-signature", st, body, 401)

    # 2. alg=none
    none_tok = f"{b64url(json.dumps({'alg': 'none', 'typ': 'JWT'}).encode())}.{p_seg}."
    st, _, body = http_req(f"{APP_BASE}/api/me", headers=bearer(none_tok))
    assert_safe_error_json("basic", "jwt-alg-none", st, body, 401)

    # 3. HS256 confusion
    hs_hdr = b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    hs_sig = b64url(hmac.new(b"confusion-key", f"{hs_hdr}.{p_seg}".encode(), hashlib.sha256).digest())
    st, _, body = http_req(f"{APP_BASE}/api/me", headers=bearer(f"{hs_hdr}.{p_seg}.{hs_sig}"))
    assert_safe_error_json("basic", "jwt-hs256", st, body, 401)

    # 4. ID token used as Bearer
    st, _, body = http_req(f"{APP_BASE}/api/me", headers=bearer(id_tok))
    assert_safe_error_json("basic", "jwt-id-token-rejected", st, body, 401)

    # 5. Wrong audience (real Keycloak token)
    wrong_aud_tok = kc_pkce_login("alice-admin", state["users"]["alice-admin"],
                                  client_id="sudarshan-wrong-aud")["access_token"]
    st, _, body = http_req(f"{APP_BASE}/api/me", headers=bearer(wrong_aud_tok))
    assert_safe_error_json("basic", "jwt-wrong-audience", st, body, 401)

    # 6. Wrong issuer (real Keycloak token from second realm)
    wrong_iss_tok = kc_pkce_login("mallory-other", state["users"]["mallory-other"],
                                  client_id="other-pkce", realm=OTHER_REALM)["access_token"]
    st, _, body = http_req(f"{APP_BASE}/api/me", headers=bearer(wrong_iss_tok))
    assert_safe_error_json("basic", "jwt-wrong-issuer", st, body, 401)

    # 7. Expired token past default 30s clock skew (real Keycloak token with 2s lifespan)
    remaining = exp_wait_until - time.time()
    if remaining > 0:
        time.sleep(remaining)
    st, _, body = http_req(f"{APP_BASE}/api/me", headers=bearer(exp_tok))
    assert_safe_error_json("basic", "jwt-expired", st, body, 401)

    # 8. Missing sub (attacker-signed RS256 token omitting sub)
    no_sub_payload = dict(claims)
    no_sub_payload.pop("sub", None)
    no_sub_tok = sign_rs256_with_ephemeral_key({"alg": "RS256", "typ": "JWT"}, no_sub_payload)
    st, _, body = http_req(f"{APP_BASE}/api/me", headers=bearer(no_sub_tok))
    assert_safe_error_json("basic", "jwt-missing-sub", st, body, 401)

    # CORS preflight allowed vs blocked
    st, hdrs, _ = http_req(f"{APP_BASE}/api/me", method="OPTIONS", headers={
        "Origin": ALLOWED_ORIGIN,
        "Access-Control-Request-Method": "GET",
    })
    check("basic", "cors-allowed-origin", st in (200, 204) and hdrs.get("access-control-allow-origin") == ALLOWED_ORIGIN,
          f"status={st} acao={hdrs.get('access-control-allow-origin')}")

    st, hdrs, _ = http_req(f"{APP_BASE}/api/me", method="OPTIONS", headers={
        "Origin": BLOCKED_ORIGIN,
        "Access-Control-Request-Method": "GET",
    })
    check("basic", "cors-blocked-origin", hdrs.get("access-control-allow-origin") is None,
          f"status={st} acao={hdrs.get('access-control-allow-origin')}")

    # Disabled optional endpoints absent (404)
    for path in (
        "/api/business/reports",
        "/api/business/mfa-protected",
        "/api/admin/identity/users",
        "/api/admin/policies",
        "/api/admin/tenants",
        "/api/admin/audit/events",
        "/actuator/prometheus",
    ):
        st, _, _ = http_req(f"{APP_BASE}{path}", headers=bearer(access_tok))
        check("basic", f"disabled-endpoint-absent:{path}", st == 404, f"got {st}")


def stage_advanced(state: dict[str, Any]) -> None:
    log("=== STAGE 3: ADVANCED PROFILE ===")
    write_env_file(state, "advanced", "opa")
    compose_cmd("advanced", "up", "-d")
    wait_for_keycloak()
    wait_for_http(f"{APP_BASE}/actuator/health", '"status":"UP"')

    svcs = running_services("advanced")
    check("advanced", "only-keycloak-postgres-sample-app", svcs == {"keycloak", "postgres", "sample-app"},
          f"got {sorted(svcs)}")

    # Flyway history isolation: ONLY audit history table exists in advanced
    tables = psql_query(
        state,
        "SELECT table_name FROM information_schema.tables WHERE table_schema='public' AND table_name LIKE 'sudarshan_%' ORDER BY 1;",
    ).splitlines()
    check("advanced", "flyway-only-audit-history",
          "sudarshan_audit_flyway_history" in tables
          and "sudarshan_policy_flyway_history" not in tables
          and "sudarshan_tenant_flyway_history" not in tables,
          f"tables={tables}")

    admin_tok = kc_pkce_login("alice-admin", state["users"]["alice-admin"])["access_token"]
    mgr_tok = kc_pkce_login("bob-manager", state["users"]["bob-manager"])["access_token"]
    viewer_tok = kc_pkce_login("carol-viewer", state["users"]["carol-viewer"])["access_token"]
    bob_sub = decode_jwt_parts(mgr_tok)[1]["sub"]
    carol_sub = decode_jwt_parts(viewer_tok)[1]["sub"]

    # RBAC / Group / Permission / Ownership allow & deny
    st, _, _ = http_req(f"{APP_BASE}/api/business/reports", headers=bearer(mgr_tok))
    check("advanced", "rbac-manager-reports-200", st == 200, f"got {st}")
    st, _, body = http_req(f"{APP_BASE}/api/business/reports", headers=bearer(viewer_tok))
    assert_safe_error_json("advanced", "rbac-viewer-reports-403", st, body, 403, "FORBIDDEN")

    # Nested group /FINANCE/PAYROLL inherits /FINANCE -> FINANCE
    st, _, _ = http_req(f"{APP_BASE}/api/business/finance/summary", headers=bearer(mgr_tok))
    check("advanced", "nested-group-finance-200", st == 200, f"got {st}")
    st, _, body = http_req(f"{APP_BASE}/api/business/finance/summary", headers=bearer(viewer_tok))
    assert_safe_error_json("advanced", "group-hr-denied-finance-403", st, body, 403, "FORBIDDEN")

    # Permission mapped from role/group
    st, _, _ = http_req(f"{APP_BASE}/api/business/reports/export", method="POST", headers=bearer(mgr_tok))
    check("advanced", "permission-export-manager-200", st == 200, f"got {st}")
    st, _, body = http_req(f"{APP_BASE}/api/business/reports/export", method="POST", headers=bearer(viewer_tok))
    assert_safe_error_json("advanced", "permission-export-viewer-403", st, body, 403, "FORBIDDEN")

    # Ownership
    st, _, _ = http_req(f"{APP_BASE}/api/business/documents/{bob_sub}", headers=bearer(mgr_tok))
    check("advanced", "ownership-self-200", st == 200, f"got {st}")
    st, _, body = http_req(f"{APP_BASE}/api/business/documents/{carol_sub}", headers=bearer(mgr_tok))
    assert_safe_error_json("advanced", "ownership-other-403", st, body, 403, "FORBIDDEN")

    # Identity Admin CRUD (positive + negative 403 + 400 + redaction)
    st, _, body = http_req(f"{APP_BASE}/api/admin/identity/users", headers=bearer(viewer_tok))
    assert_safe_error_json("advanced", "identity-admin-viewer-403", st, body, 403, "FORBIDDEN")

    st, _, body = http_req(f"{APP_BASE}/api/admin/identity/users", method="POST",
                           headers=bearer(admin_tok), body={"profile": {}})
    assert_safe_error_json("advanced", "identity-admin-invalid-400", st, body, 400)

    temp_username = f"e2e-temp-{int(time.time())}"
    st, _, body = http_req(
        f"{APP_BASE}/api/admin/identity/users",
        method="POST",
        headers=bearer(admin_tok),
        body={
            "profile": {
                "username": temp_username,
                "email": f"{temp_username}@tenant-a.test",
                "firstName": "Temp",
                "lastName": "User",
                "emailVerified": True,
            },
            "enabled": True,
            "metadata": {
                "attributes": {
                    "tenant_id": ["tenant-a"],
                    "secret_note": [state["leak_sentinel"]],
                }
            },
        },
    )
    check("advanced", "identity-create-user-201", st == 201, f"got {st} body={body[:200]}")
    created_user_id = json.loads(body)["id"]
    # Confirm admin response carries no password/secret credential fields (user metadata round-trips to authorized admin)
    check("advanced", "identity-create-no-credential-fields",
          "credentials" not in body.lower() and "clientsecret" not in body.lower())

    st, _, body = http_req(f"{APP_BASE}/api/admin/identity/users/{created_user_id}", headers=bearer(admin_tok))
    check("advanced", "identity-get-user-200", st == 200 and temp_username in body, f"got {st}")
    st, _, _ = http_req(f"{APP_BASE}/api/admin/identity/users/{created_user_id}/deactivate",
                        method="POST", headers=bearer(admin_tok))
    check("advanced", "identity-deactivate-user-204", st == 204, f"got {st}")
    st, _, _ = http_req(f"{APP_BASE}/api/admin/identity/users/{created_user_id}/activate",
                        method="POST", headers=bearer(admin_tok))
    check("advanced", "identity-activate-user-204", st == 204, f"got {st}")
    st, _, _ = http_req(f"{APP_BASE}/api/admin/identity/users/{created_user_id}/roles/realm/VIEWER",
                        method="PUT", headers=bearer(admin_tok))
    check("advanced", "identity-assign-role-204", st == 204, f"got {st}")
    st, _, _ = http_req(f"{APP_BASE}/api/admin/identity/users/{created_user_id}",
                        method="DELETE", headers=bearer(admin_tok))
    check("advanced", "identity-delete-user-204", st == 204, f"got {st}")

    # Wait briefly for async audit flush
    time.sleep(2)
    st, _, body = http_req(f"{APP_BASE}/api/admin/audit/events?limit=50", headers=bearer(admin_tok))
    check("advanced", "audit-events-200", st == 200, f"got {st}")
    events = json.loads(body)
    check("advanced", "audit-events-nonempty", len(events) >= 3, f"count={len(events)}")
    check("advanced", "audit-redacts-sentinel", state["leak_sentinel"] not in body)
    assert_no_leaks("advanced", "audit-events-json", body)

    st, _, csv_body = http_req(f"{APP_BASE}/api/admin/audit/export?format=csv&limit=20", headers=bearer(admin_tok))
    check("advanced", "audit-export-csv-200", st == 200 and "eventId" in csv_body, f"got {st}")
    st, _, jsonl_body = http_req(f"{APP_BASE}/api/admin/audit/export?format=jsonl&limit=20", headers=bearer(admin_tok))
    check("advanced", "audit-export-jsonl-200", st == 200 and "\n" in jsonl_body.strip() or jsonl_body.startswith("{"),
          f"got {st}")
    assert_no_leaks("advanced", "audit-export-csv", csv_body)
    assert_no_leaks("advanced", "audit-export-jsonl", jsonl_body)

    st, _, verify_body = http_req(f"{APP_BASE}/api/admin/audit/verify", headers=bearer(admin_tok))
    verify = json.loads(verify_body)
    check("advanced", "audit-hash-chain-intact", st == 200 and verify.get("intact") is True,
          f"verify={verify}")
    db_audit_count = int(psql_query(state, "SELECT count(*) FROM sudarshan_audit_events;") or "0")
    check("advanced", "audit-persisted-in-postgres", db_audit_count >= len(events),
          f"db_rows={db_audit_count} api_events={len(events)}")

    # Disabled enterprise-only endpoints absent in advanced
    for path in ("/api/admin/policies", "/api/admin/tenants", "/api/business/mfa-protected"):
        st, _, _ = http_req(f"{APP_BASE}{path}", headers=bearer(admin_tok))
        check("advanced", f"enterprise-endpoint-absent:{path}", st == 404, f"got {st}")

    # Authenticated Prometheus endpoint check & zero PII labels
    st, _, _ = http_req(f"{APP_BASE}/actuator/prometheus")
    check("advanced", "prometheus-requires-auth-401", st == 401, f"got {st}")
    st, _, prom_body = http_req(f"{APP_BASE}/actuator/prometheus", headers=bearer(admin_tok))
    check("advanced", "prometheus-metrics-200",
          st == 200 and "http_server_requests_seconds" in prom_body
          and "spring_security_http_secured_requests_seconds" in prom_body, f"got {st}")
    for forbidden in ("alice-admin", "bob-manager", bob_sub, "tenant-a", "Bearer "):
        check("advanced", f"prometheus-no-pii:{forbidden}", forbidden not in prom_body)


def stage_enterprise_internal(state: dict[str, Any]) -> None:
    log("=== STAGE 4A: ENTERPRISE PROFILE (POLICY_PROVIDER=internal) ===")
    start_otel_sink()
    write_env_file(state, "enterprise", "internal", otel_endpoint="http://otel-sink:4318/v1/traces")
    compose_cmd("enterprise", "up", "-d", "--no-deps", "postgres", "redis", "opa")
    ensure_prom_token(state)
    compose_cmd("enterprise", "up", "-d")
    wait_for_http(f"{APP_BASE}/actuator/health", '"status":"UP"')
    wait_for_http(f"{OPA_BASE}/health")
    wait_for_http(f"{PROM_BASE}/-/healthy")
    wait_for_http(f"{GRAFANA_BASE}/api/health", '"database": "ok"')

    # Check all 3 Flyway history tables isolated
    tables = psql_query(
        state,
        "SELECT table_name FROM information_schema.tables WHERE table_schema='public' AND table_name LIKE 'sudarshan_%' ORDER BY 1;",
    ).splitlines()
    for expected in (
        "sudarshan_audit_flyway_history",
        "sudarshan_policy_flyway_history",
        "sudarshan_tenant_flyway_history",
    ):
        check("enterprise-internal", f"flyway-table-present:{expected}", expected in tables, f"tables={tables}")

    alice_tok = kc_pkce_login("alice-admin", state["users"]["alice-admin"])["access_token"]
    dave_tok = kc_pkce_login("dave-tenant-b", state["users"]["dave-tenant-b"])["access_token"]
    eve_tok = kc_pkce_login("eve-platform", state["users"]["eve-platform"])["access_token"]
    bob_tok = kc_pkce_login("bob-manager", state["users"]["bob-manager"])["access_token"]
    carol_tok = kc_pkce_login("carol-viewer", state["users"]["carol-viewer"])["access_token"]
    mfa_ok_tok = kc_pkce_login("bob-manager", state["users"]["bob-manager"], client_id="sudarshan-mfa-pkce")["access_token"]
    mfa_stale_tok = kc_pkce_login("bob-manager", state["users"]["bob-manager"], client_id="sudarshan-mfa-stale-pkce")["access_token"]

    # Verify token claim shapes once
    _, alice_claims, _ = decode_jwt_parts(alice_tok)
    _, mfa_ok_claims, _ = decode_jwt_parts(mfa_ok_tok)
    check("enterprise-internal", "token-has-tenant-id", alice_claims.get("tenant_id") == "tenant-a",
          f"tenant_id={alice_claims.get('tenant_id')}")
    check("enterprise-internal", "token-has-amr-list", isinstance(mfa_ok_claims.get("amr"), list),
          f"amr={mfa_ok_claims.get('amr')}")

    # Multi-tenancy: register tenants as PLATFORM_ADMIN
    for tid, name in (("tenant-a", "Tenant A"), ("tenant-b", "Tenant B"), ("platform-ops", "Platform Ops")):
        st, _, body = http_req(
            f"{APP_BASE}/api/admin/tenants",
            method="POST",
            headers=bearer(eve_tok),
            body={"tenantId": tid, "displayName": name},
        )
        check("enterprise-internal", f"tenant-register:{tid}", st in (201, 409), f"got {st} {body[:120]}")

    # Tenant-a admin cannot list tenants (platform-wide) or read tenant-b
    st, _, body = http_req(f"{APP_BASE}/api/admin/tenants", headers=bearer(alice_tok))
    assert_safe_error_json("enterprise-internal", "tenant-a-admin-denied-list-all", st, body, 403, "TENANT_ACCESS_DENIED")
    st, _, body = http_req(f"{APP_BASE}/api/admin/tenants/tenant-b", headers=bearer(alice_tok))
    assert_safe_error_json("enterprise-internal", "tenant-a-admin-denied-tenant-b", st, body, 403, "TENANT_ACCESS_DENIED")
    # Platform admin can list tenants
    st, _, body = http_req(f"{APP_BASE}/api/admin/tenants", headers=bearer(eve_tok))
    check("enterprise-internal", "platform-admin-list-tenants-200", st == 200 and "tenant-b" in body, f"got {st}")

    # Tenant isolation & spoofed X-Tenant-Id ignored
    st, _, body = http_req(f"{APP_BASE}/api/business/tenant-records",
                           headers=bearer(alice_tok, {"X-Tenant-Id": "tenant-b"}))
    check("enterprise-internal", "spoofed-x-tenant-id-ignored",
          st == 200 and json.loads(body).get("tenantId") == "tenant-a", f"body={body}")
    st, _, body = http_req(f"{APP_BASE}/api/business/tenant-records", headers=bearer(dave_tok))
    check("enterprise-internal", "tenant-b-isolated",
          st == 200 and json.loads(body).get("tenantId") == "tenant-b", f"body={body}")

    # Cross-tenant audit isolation
    st, _, body = http_req(f"{APP_BASE}/api/admin/audit/events?tenantId=tenant-b", headers=bearer(alice_tok))
    assert_safe_error_json("enterprise-internal", "cross-tenant-audit-denied", st, body, 403, "TENANT_ACCESS_DENIED")
    st, _, body = http_req(f"{APP_BASE}/api/admin/audit/verify", headers=bearer(alice_tok))
    assert_safe_error_json("enterprise-internal", "tenant-admin-audit-verify-denied", st, body, 403, "TENANT_ACCESS_DENIED")
    st, _, body = http_req(f"{APP_BASE}/api/admin/audit/verify", headers=bearer(eve_tok))
    check("enterprise-internal", "platform-admin-audit-verify-200", st == 200 and json.loads(body).get("intact") is True)

    # MFA step-up enforcement
    st, hdrs, body = http_req(f"{APP_BASE}/api/business/mfa-protected", headers=bearer(bob_tok))
    assert_safe_error_json("enterprise-internal", "mfa-low-acr-401", st, body, 401, "MFA_REQUIRED")
    check("enterprise-internal", "mfa-rfc9470-challenge-header",
          "insufficient_user_authentication" in hdrs.get("www-authenticate", ""),
          hdrs.get("www-authenticate", ""))

    # Note: Keycloak 26 rightly ignores hardcoded mappers on reserved auth_time, always emitting
    # the real authentication instant; stale maxAuthAge denial is verified in EnterpriseIdentityTest.
    _, stale_claims, _ = decode_jwt_parts(mfa_stale_tok)
    check("enterprise-internal", "mfa-keycloak-protects-reserved-auth-time",
          isinstance(stale_claims.get("auth_time"), (int, float)) and stale_claims["auth_time"] > 1700000000,
          f"auth_time={stale_claims.get('auth_time')}")

    st, _, body = http_req(f"{APP_BASE}/api/business/mfa-protected", headers=bearer(mfa_ok_tok))
    check("enterprise-internal", "mfa-compliant-200", st == 200 and "verified" in body, f"got {st}")

    # Dynamic policy lifecycle (create v1 ALLOW, simulate, test, create v2 DENY, activate v2, verify cache invalidation, rollback v1)
    policy_id = f"e2e-reports-policy-{int(time.time())}"
    v1_payload = {
        "policyId": policy_id,
        "name": "Allow finance managers on reports",
        "tenantId": "tenant-a",
        "priority": 100,
        "effect": "ALLOW",
        "specification": {
            "rules": [{
                "action": "reports",
                "roles": ["MANAGER"],
                "conditions": [{"attribute": "department", "operator": "EQUALS", "operands": ["finance"]}],
            }]
        },
    }
    # Cross-tenant policy creation denied
    cross_payload = dict(v1_payload, policyId=f"cross-{int(time.time())}", tenantId="tenant-b")
    st, _, body = http_req(f"{APP_BASE}/api/admin/policies", method="POST", headers=bearer(alice_tok), body=cross_payload)
    assert_safe_error_json("enterprise-internal", "cross-tenant-policy-create-denied", st, body, 403, "TENANT_ACCESS_DENIED")

    st, _, body = http_req(f"{APP_BASE}/api/admin/policies", method="POST", headers=bearer(alice_tok), body=v1_payload)
    check("enterprise-internal", "policy-create-v1-201", st == 201 and json.loads(body).get("version") == 1, f"got {st} {body[:200]}")

    # Manager in tenant-a (department=finance) allowed
    st, _, _ = http_req(f"{APP_BASE}/api/business/reports", headers=bearer(bob_tok))
    check("enterprise-internal", "policy-v1-allows-finance-manager", st == 200, f"got {st}")

    # Create v2 DENY (active immediately? check!)
    v2_payload = {
        "policyId": policy_id,
        "name": "Deny finance managers on reports (v2)",
        "tenantId": "tenant-a",
        "priority": 100,
        "effect": "DENY",
        "specification": {
            "rules": [{
                "action": "reports",
                "roles": ["MANAGER"],
                "conditions": [{"attribute": "department", "operator": "EQUALS", "operands": ["finance"]}],
            }]
        },
    }
    # Simulate v2 candidate BEFORE creating/activating
    sim_req = {
        "candidate": v2_payload,
        "request": {
            "principal": {"subject": "bob", "roles": ["MANAGER"], "attributes": {"department": "finance"}},
            "resourceType": "reports",
            "action": "reports",
            "tenantId": "tenant-a",
        },
    }
    st, _, body = http_req(f"{APP_BASE}/api/admin/policies/simulate", method="POST",
                           headers=bearer(alice_tok), body=sim_req)
    check("enterprise-internal", "policy-simulate-v2-deny", st == 200 and json.loads(body).get("outcome") == "DENY",
          f"body={body}")

    # Declarative policy test suite
    test_payload = {
        "candidate": v2_payload,
        "testCases": [
            {
                "name": "finance manager denied",
                "request": sim_req["request"],
                "expectedOutcome": "DENY",
            },
            {
                "name": "hr manager abstains",
                "request": {
                    "principal": {"subject": "hr-mgr", "roles": ["MANAGER"], "attributes": {"department": "hr"}},
                    "resourceType": "reports",
                    "action": "reports",
                    "tenantId": "tenant-a",
                },
                "expectedOutcome": "ABSTAIN",
            },
        ],
    }
    st, _, body = http_req(f"{APP_BASE}/api/admin/policies/test", method="POST",
                           headers=bearer(alice_tok), body=test_payload)
    check("enterprise-internal", "policy-test-suite-passed",
          st == 200 and json.loads(body).get("passed") is True, f"body={body}")

    # Create v2 version -> inactive by default until activated (or active if update activates)
    st, _, body = http_req(f"{APP_BASE}/api/admin/policies/{policy_id}/versions", method="POST",
                           headers=bearer(alice_tok), body=v2_payload)
    check("enterprise-internal", "policy-create-v2-201", st == 201, f"got {st} {body[:200]}")
    v2_active = json.loads(body).get("active")
    if not v2_active:
        st, _, _ = http_req(f"{APP_BASE}/api/business/reports", headers=bearer(bob_tok))
        check("enterprise-internal", "policy-v2-inactive-still-allows", st == 200, f"got {st}")
        st, _, _ = http_req(f"{APP_BASE}/api/admin/policies/{policy_id}/versions/2/activate",
                            method="POST", headers=bearer(alice_tok))
        check("enterprise-internal", "policy-activate-v2-200", st == 200, f"got {st}")

    # Cache invalidation: bob now DENIED
    st, _, body = http_req(f"{APP_BASE}/api/business/reports", headers=bearer(bob_tok))
    assert_safe_error_json("enterprise-internal", "policy-v2-denies-after-invalidation", st, body, 403, "FORBIDDEN")

    # Rollback to v1 -> bob ALLOWED again
    st, _, _ = http_req(f"{APP_BASE}/api/admin/policies/{policy_id}/versions/1/rollback",
                        method="POST", headers=bearer(alice_tok))
    check("enterprise-internal", "policy-rollback-v1-200", st == 200, f"got {st}")
    st, _, _ = http_req(f"{APP_BASE}/api/business/reports", headers=bearer(bob_tok))
    check("enterprise-internal", "policy-v1-restored-allows", st == 200, f"got {st}")

    # Cleanup test policy so it doesn't interfere with OPA or load tests
    http_req(f"{APP_BASE}/api/admin/policies/{policy_id}", method="DELETE", headers=bearer(alice_tok))

    # Wait for Prometheus scrape & verify target UP + Grafana datasource health
    time.sleep(8)
    st, _, body = http_req(f"{PROM_BASE}/api/v1/targets")
    check("enterprise-internal", "prometheus-target-up",
          st == 200 and '"health":"up"' in body and "sudarshan-sample-app" in body, f"got {st} {body[:200]}")

    prom_tok = ensure_prom_token(state)
    st, _, prom_metrics = http_req(f"{APP_BASE}/actuator/prometheus", headers=bearer(prom_tok))
    check("enterprise-internal", "prometheus-sudarshan-policy-metrics-present",
          st == 200 and "sudarshan_policy_evaluation_duration" in prom_metrics, f"got {st}")

    gf_auth = base64.b64encode(f"{state['grafana_admin_user']}:{state['grafana_admin_password']}".encode()).decode()
    st, _, ds_body = http_req(f"{GRAFANA_BASE}/api/datasources", headers={"Authorization": f"Basic {gf_auth}"})
    check("enterprise-internal", "grafana-prometheus-datasource-present",
          st == 200 and "Prometheus" in ds_body, f"got {st}")
    ds_uid = json.loads(ds_body)[0]["uid"]
    st, _, health_body = http_req(f"{GRAFANA_BASE}/api/datasources/uid/{ds_uid}/health",
                                  headers={"Authorization": f"Basic {gf_auth}"})
    check("enterprise-internal", "grafana-datasource-health-ok",
          st == 200 and "OK" in health_body, f"got {st} {health_body}")

    # Verify OTLP spans arrived without sensitive tags
    time.sleep(6)
    st, _, sink_body = http_req("http://127.0.0.1:14318/stats")
    sink = json.loads(sink_body)
    check("enterprise-internal", "otel-spans-exported", st == 200 and sink.get("count", 0) > 0,
          f"count={sink.get('count')} bytes={sink.get('bytes')}")
    printable = sink.get("printable", "")
    assert_no_leaks("enterprise-internal", "otel-spans", printable)
    check("enterprise-internal", "otel-spans-no-bearer", "Bearer " not in printable)
    # Ensure viewer still denied
    st, _, body = http_req(f"{APP_BASE}/api/business/reports", headers=bearer(carol_tok))
    assert_safe_error_json("enterprise-internal", "viewer-denied-in-enterprise", st, body, 403, "FORBIDDEN")


def stage_enterprise_opa_and_chaos(state: dict[str, Any]) -> None:
    log("=== STAGE 4B: ENTERPRISE PROFILE (POLICY_PROVIDER=opa) ===")
    write_env_file(state, "enterprise", "opa", otel_endpoint="http://otel-sink:4318/v1/traces")
    ensure_prom_token(state)
    compose_cmd("enterprise", "up", "-d", "sample-app")
    wait_for_http(f"{APP_BASE}/actuator/health", '"status":"UP"')

    alice_tok = kc_pkce_login("alice-admin", state["users"]["alice-admin"])["access_token"]
    bob_bundle = kc_pkce_login("bob-manager", state["users"]["bob-manager"])
    bob_tok = bob_bundle["access_token"]
    bob_refresh = bob_bundle["refresh_token"]
    carol_tok = kc_pkce_login("carol-viewer", state["users"]["carol-viewer"])["access_token"]
    eve_tok = kc_pkce_login("eve-platform", state["users"]["eve-platform"])["access_token"]
    bob_sub = decode_jwt_parts(bob_tok)[1]["sub"]
    carol_sub = decode_jwt_parts(carol_tok)[1]["sub"]

    # Note: sample-app registers tenants idempotently via platform admin; JpaTenantRepository persists across restarts.
    # Verify tenant-a persisted cleanly when switching from internal -> opa without re-registering:
    st, _, persisted_tenants = http_req(f"{APP_BASE}/api/admin/tenants", headers=bearer(eve_tok))
    check("enterprise-opa", "tenants-persisted-across-restart",
          st == 200 and "tenant-a" in persisted_tenants and "tenant-b" in persisted_tenants,
          f"status={st} body={persisted_tenants[:200]}")

    # OPA Rego allow/deny
    st, _, _ = http_req(f"{APP_BASE}/api/business/reports", headers=bearer(bob_tok))
    check("enterprise-opa", "opa-allows-manager-reports", st == 200, f"got {st}")
    st, _, _ = http_req(f"{APP_BASE}/api/business/finance/summary", headers=bearer(bob_tok))
    check("enterprise-opa", "opa-allows-finance-group", st == 200, f"got {st}")
    st, _, _ = http_req(f"{APP_BASE}/api/business/documents/{bob_sub}", headers=bearer(bob_tok))
    check("enterprise-opa", "opa-allows-owner-document", st == 200, f"got {st}")
    st, _, body = http_req(f"{APP_BASE}/api/business/documents/{carol_sub}", headers=bearer(bob_tok))
    assert_safe_error_json("enterprise-opa", "opa-denies-other-owner", st, body, 403, "FORBIDDEN")
    st, _, body = http_req(f"{APP_BASE}/api/business/reports", headers=bearer(carol_tok))
    assert_safe_error_json("enterprise-opa", "opa-denies-viewer", st, body, 403, "FORBIDDEN")

    log("=== STAGE 5: CHAOS, OUTAGE, TAMPERING & PERSISTENCE DRILLS ===")
    # 1. Stop OPA -> uncached request must fail closed (never bypass)
    compose_cmd("enterprise", "stop", "opa")
    time.sleep(2)
    # Use alice (different cache key than bob) and a fresh action (exportReports) so Redis cache misses and OPA is called!
    st, _, body = http_req(f"{APP_BASE}/api/business/reports/export", method="POST", headers=bearer(alice_tok))
    assert_safe_error_json("chaos", "opa-down-fails-closed", st, body, 403, "FORBIDDEN")
    compose_cmd("enterprise", "start", "opa")
    wait_for_http(f"{OPA_BASE}/health")
    time.sleep(2)
    st, _, _ = http_req(f"{APP_BASE}/api/business/reports/export", method="POST", headers=bearer(alice_tok))
    check("chaos", "opa-recovery-allows-again", st == 200, f"got {st}")

    # 2. Stop Redis -> under opa (FAIL_CLOSED cache mode) must fail closed without bypass
    compose_cmd("enterprise", "stop", "redis")
    time.sleep(2)
    st, _, body = http_req(f"{APP_BASE}/api/business/reports", headers=bearer(bob_tok))
    assert_safe_error_json("chaos", "redis-down-fails-closed-no-bypass", st, body, 403, "FORBIDDEN")
    compose_cmd("enterprise", "start", "redis")
    time.sleep(5)
    st, _, _ = http_req(f"{APP_BASE}/api/business/reports", headers=bearer(bob_tok))
    check("chaos", "redis-recovery-allows-again", st == 200, f"got {st}")

    # 3. Keycloak refresh token rotation reuse + logout session revocation
    rst, rbody = kc_refresh(bob_refresh)
    check("chaos", "refresh-rotation-first-use-200", rst == 200, f"got {rst}")
    new_refresh = json.loads(rbody)["refresh_token"]
    rst_reuse, _ = kc_refresh(bob_refresh)
    check("chaos", "refresh-rotation-reuse-rejected", rst_reuse in (400, 401), f"got {rst_reuse}")
    lstatus = kc_logout(new_refresh)
    check("chaos", "session-logout-204", lstatus in (200, 204), f"got {lstatus}")
    rst_after_logout, _ = kc_refresh(new_refresh)
    check("chaos", "refresh-after-logout-rejected", rst_after_logout in (400, 401), f"got {rst_after_logout}")

    # 4. Restart persistence drill (Postgres + Keycloak + sample-app)
    time.sleep(2)
    before_count = int(psql_query(state, "SELECT count(*) FROM sudarshan_audit_events;") or "0")
    check("chaos", "audit-rows-persisted-before-restart", before_count > 0, f"rows={before_count}")
    compose_cmd("enterprise", "restart", "postgres", "keycloak", "sample-app")
    wait_for_keycloak()
    wait_for_http(f"{APP_BASE}/actuator/health", '"status":"UP"')
    after_count = int(psql_query(state, "SELECT count(*) FROM sudarshan_audit_events;") or "0")
    check("chaos", "audit-rows-survive-restart", after_count >= before_count,
          f"before={before_count} after={after_count}")

    # Mint fresh platform token after restart
    eve_tok = kc_pkce_login("eve-platform", state["users"]["eve-platform"])["access_token"]
    st, _, verify_body = http_req(f"{APP_BASE}/api/admin/audit/verify", headers=bearer(eve_tok))
    check("chaos", "audit-chain-intact-after-restart", st == 200 and json.loads(verify_body).get("intact") is True)

    # 5. Tamper audit event via direct SQL UPDATE -> verify detects exact broken event ID
    victim_id = psql_query(state, "SELECT event_id FROM sudarshan_audit_events ORDER BY chain_sequence ASC LIMIT 1;")
    check("chaos", "picked-tamper-target-row", bool(victim_id), f"id={victim_id}")
    psql_query(state, f"UPDATE sudarshan_audit_events SET action='TAMPERED_ACTION' WHERE event_id='{victim_id}';")
    st, _, tampered_body = http_req(f"{APP_BASE}/api/admin/audit/verify", headers=bearer(eve_tok))
    tampered = json.loads(tampered_body)
    check("chaos", "audit-tamper-detected",
          st == 200 and tampered.get("intact") is False and tampered.get("brokenEventId") == victim_id,
          f"verify={tampered}")

    # 6. Full container log & Prometheus leak scan
    logs = compose_cmd("enterprise", "logs", "--no-color", "sample-app", "prometheus").stdout
    assert_no_leaks("chaos", "compose-logs", logs)
    prom_tok = ensure_prom_token(state)
    st, _, prom_body = http_req(f"{APP_BASE}/actuator/prometheus", headers=bearer(prom_tok))
    check("chaos", "prometheus-after-restart-200", st == 200, f"got {st}")
    assert_no_leaks("chaos", "prometheus-scrape", prom_body)
    stop_otel_sink()


def stage_load(state: dict[str, Any]) -> None:
    log("=== STAGE 6: K6 LOAD BASELINE ===")
    # Ensure enterprise/opa stack is healthy with fresh tokens
    ensure_prom_token(state)
    eve_tok = kc_pkce_login("eve-platform", state["users"]["eve-platform"])["access_token"]
    for tid, name in (("tenant-a", "Tenant A"), ("tenant-b", "Tenant B"), ("platform-ops", "Platform Ops")):
        http_req(f"{APP_BASE}/api/admin/tenants", method="POST",
                 headers=bearer(eve_tok), body={"tenantId": tid, "displayName": name})

    alice_tok = kc_pkce_login("alice-admin", state["users"]["alice-admin"])["access_token"]
    bob_tok = kc_pkce_login("bob-manager", state["users"]["bob-manager"])["access_token"]
    dave_tok = kc_pkce_login("dave-tenant-b", state["users"]["dave-tenant-b"])["access_token"]

    report_rows: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory() as tmp:
        for scenario in ("public", "me", "rbac", "policy", "tenant_audit"):
            for vus in (10, 50, 100):
                summary_path = Path(tmp) / f"{scenario}-{vus}.json"
                env = os.environ.copy()
                env.update({
                    "BASE_URL": APP_BASE,
                    "SCENARIO": scenario,
                    "TARGET_VUS": str(vus),
                    "DURATION": "10s",
                    "ADMIN_TOKEN": alice_tok,
                    "MANAGER_TOKEN": bob_tok,
                    "TENANT_A_TOKEN": alice_tok,
                    "TENANT_B_TOKEN": dave_tok,
                })
                proc = run_cmd(
                    ["k6", "run", "--quiet", "--summary-export", str(summary_path),
                     str(REPO_ROOT / "scripts" / "load-test.js")],
                    env=env,
                    check_rc=False,
                )
                if not summary_path.exists():
                    record("load", f"{scenario}@{vus}vus", False, f"k6 rc={proc.returncode}")
                    continue
                summary = json.loads(summary_path.read_text(encoding="utf-8"))
                metrics = summary.get("metrics", {})
                dur = metrics.get("http_req_duration", {})
                reqs = metrics.get("http_reqs", {})
                failed = metrics.get("http_req_failed", {})
                row = {
                    "scenario": scenario,
                    "vus": vus,
                    "rps": round(float(reqs.get("rate", 0.0)), 1),
                    "p50_ms": round(float(dur.get("med", 0.0)), 2),
                    "p95_ms": round(float(dur.get("p(95)", 0.0)), 2),
                    "p99_ms": round(float(dur.get("p(99)", 0.0)), 2),
                    "err_rate": round(float(failed.get("value", 0.0)), 4),
                    "checks_ok": proc.returncode == 0,
                }
                report_rows.append(row)
                log(f"  k6 {scenario}@{vus}vus: rps={row['rps']} p50={row['p50_ms']}ms p95={row['p95_ms']}ms err={row['err_rate']}")
                check("load", f"{scenario}@{vus}vus-err<1%", row["err_rate"] < 0.01, f"err={row['err_rate']}")

    stats = run_cmd(["docker", "stats", "--no-stream", "--format",
                     "{{.Name}} cpu={{.CPUPerc}} mem={{.MemUsage}}"]).stdout.strip()
    out_file = DOCKER_DIR / ".e2e-load-results.json"
    out_file.write_text(json.dumps({"rows": report_rows, "docker_stats": stats}, indent=2), encoding="utf-8")
    os.chmod(out_file, 0o600)


def stage_cleanup() -> None:
    log("=== CLEANUP (preserving root .env) ===")
    stop_otel_sink()
    if ENV_FILE.exists():
        compose_cmd("enterprise", "down", "-v", "--remove-orphans", check_rc=False)
    for path in (ENV_FILE, PROM_TOKEN_FILE, STATE_FILE, DOCKER_DIR / ".e2e-load-results.json"):
        if path.exists():
            path.unlink()
    if KEYCLOAK_IMPORT_DIR.exists():
        shutil.rmtree(KEYCLOAK_IMPORT_DIR, ignore_errors=True)
    log("Cleanup complete.")


def write_summary(out_path: str | None) -> None:
    passed = sum(1 for r in RESULTS if r["passed"])
    failed = sum(1 for r in RESULTS if not r["passed"])
    summary = {"passed": passed, "failed": failed, "checks": RESULTS}
    if out_path:
        Path(out_path).write_text(json.dumps(summary, indent=2), encoding="utf-8")
    log(f"Summary: {passed} passed, {failed} failed")


def main() -> int:
    parser = argparse.ArgumentParser(description="Sudarshan comprehensive E2E verifier")
    parser.add_argument("--stage", default="all",
                        choices=["prepare", "basic", "advanced", "enterprise", "chaos", "load", "cleanup", "all"])
    parser.add_argument("--results-json", default=None)
    args = parser.parse_args()

    try:
        if args.stage == "cleanup":
            stage_cleanup()
            return 0
        state = generate_state()
        stage_prepare(state)
        if args.stage == "prepare":
            return 0
        if args.stage in ("basic", "all"):
            stage_basic(state)
        if args.stage in ("advanced", "all"):
            stage_advanced(state)
        if args.stage in ("enterprise", "all"):
            stage_enterprise_internal(state)
        if args.stage in ("chaos", "all"):
            stage_enterprise_opa_and_chaos(state)
        if args.stage in ("load", "all"):
            stage_load(state)
        if args.stage == "all":
            stage_cleanup()
        write_summary(args.results_json)
        return 0
    except Exception as exc:  # noqa: BLE001
        log(f"ERROR: {exc}")
        write_summary(args.results_json)
        if args.stage == "all":
            stage_cleanup()
        return 1


if __name__ == "__main__":
    sys.exit(main())
