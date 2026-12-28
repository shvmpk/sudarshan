import http from 'k6/http';
import { check, group } from 'k6';

/**
 * Reusable Sudarshan k6 load-baseline script.
 *
 * All URLs and pre-minted Keycloak tokens are supplied via environment
 * variables (never hardcoded). Run per concurrency tier (10, 50, 100) and
 * per scenario or "all":
 *
 *   BASE_URL=http://localhost:8080 \
 *   SCENARIO=all \
 *   TARGET_VUS=50 \
 *   DURATION=15s \
 *   ADMIN_TOKEN=... \
 *   MANAGER_TOKEN=... \
 *   TENANT_A_TOKEN=... \
 *   TENANT_B_TOKEN=... \
 *   POLICY_ID=... \
 *   k6 run --summary-export=summary.json scripts/load-test.js
 */
const BASE_URL = __ENV.BASE_URL || 'http://localhost:8080';
const SCENARIO = __ENV.SCENARIO || 'all';
const TARGET_VUS = parseInt(__ENV.TARGET_VUS || '10', 10);
const DURATION = __ENV.DURATION || '15s';
const ADMIN_TOKEN = __ENV.ADMIN_TOKEN || '';
const MANAGER_TOKEN = __ENV.MANAGER_TOKEN || '';
const TENANT_A_TOKEN = __ENV.TENANT_A_TOKEN || '';
const TENANT_B_TOKEN = __ENV.TENANT_B_TOKEN || '';

export const options = {
  scenarios: {
    baseline: {
      executor: 'constant-vus',
      vus: TARGET_VUS,
      duration: DURATION,
    },
  },
  thresholds: {
    http_req_failed: ['rate<0.01'],
  },
};

function authHeaders(token) {
  return {
    headers: {
      Authorization: `Bearer ${token}`,
      'Content-Type': 'application/json',
    },
  };
}

function runPublic() {
  const res = http.get(`${BASE_URL}/api/public/info`, { tags: { scenario: 'public_info' } });
  check(res, { 'public_info 200': (r) => r.status === 200 });
}

function runMe() {
  const res = http.get(`${BASE_URL}/api/me`, Object.assign(authHeaders(MANAGER_TOKEN), { tags: { scenario: 'jwt_me' } }));
  check(res, { 'jwt_me 200': (r) => r.status === 200 });
}

function runRbacGroupPermission() {
  const r1 = http.get(`${BASE_URL}/api/business/reports`, Object.assign(authHeaders(MANAGER_TOKEN), { tags: { scenario: 'rbac_reports' } }));
  const r2 = http.get(`${BASE_URL}/api/business/finance/summary`, Object.assign(authHeaders(MANAGER_TOKEN), { tags: { scenario: 'group_finance' } }));
  const r3 = http.post(`${BASE_URL}/api/business/reports/export`, '{}', Object.assign(authHeaders(MANAGER_TOKEN), { tags: { scenario: 'perm_export' } }));
  check(r1, { 'rbac_reports 200': (r) => r.status === 200 });
  check(r2, { 'group_finance 200': (r) => r.status === 200 });
  check(r3, { 'perm_export 200': (r) => r.status === 200 });
}

function runPolicyEvaluation() {
  const res = http.get(`${BASE_URL}/api/business/reports`, Object.assign(authHeaders(ADMIN_TOKEN), { tags: { scenario: 'policy_eval' } }));
  check(res, { 'policy_eval 200': (r) => r.status === 200 });
}

function runTenantAndAuditWrite() {
  const token = (__ITER % 2 === 0) ? TENANT_A_TOKEN : TENANT_B_TOKEN;
  const r1 = http.get(`${BASE_URL}/api/business/tenant-records`, Object.assign(authHeaders(token), { tags: { scenario: 'tenant_read' } }));
  check(r1, { 'tenant_read 200': (r) => r.status === 200 });
  if (ADMIN_TOKEN) {
    // Triggers an authenticated audit-logged read/query under load.
    const r2 = http.get(`${BASE_URL}/api/admin/audit/events?limit=5`, Object.assign(authHeaders(ADMIN_TOKEN), { tags: { scenario: 'audit_write_load' } }));
    check(r2, { 'audit_write_load 200': (r) => r.status === 200 });
  }
}

export default function () {
  if (SCENARIO === 'public') {
    runPublic();
  } else if (SCENARIO === 'me') {
    runMe();
  } else if (SCENARIO === 'rbac') {
    runRbacGroupPermission();
  } else if (SCENARIO === 'policy') {
    runPolicyEvaluation();
  } else if (SCENARIO === 'tenant_audit') {
    runTenantAndAuditWrite();
  } else {
    group('all', () => {
      runPublic();
      runMe();
      runRbacGroupPermission();
      runPolicyEvaluation();
      runTenantAndAuditWrite();
    });
  }
}
