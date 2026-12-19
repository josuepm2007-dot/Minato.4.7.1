# Security Summary

**Reviewed Files**: 28+ backend routes, core security/vault modules, Firestore rules, and frontend shell (`MINATO Beta 4.1.1`)
**Issues Resolved**: 3 (`/api/agent/audit`, `/api/engineering/bus`, and `/api/engineering/overview` multi-user isolation gaps; previous Phase 1 fixes confirmed intact)

### Issues Resolved
| Area | File | Line | What Was Happening | Impact | Status | How It Was Fixed |
|---|---|---|---|---|---|---|
| Missing Per-User Audit Isolation | `server/agent.ts`, `server/routes/agent.ts`, and `AgentTools` callers (`liveStudio.ts`, `repos.ts`, `supervisor.ts`, `orchestrator.ts`) | 121–165, 297–310, 500–575 | Command audit entries (`CommandAuditEntry`) did not record `ownerUid`, `AgentTools` did not accept an owner identity, and `GET /api/agent/audit` returned the global command history to any authenticated caller without filtering or standalone `401` guard. | Medium/High (cross-user command history disclosure in multi-user deployments) | Fixed | Added verifiable `ownerUid` to every new `CommandAuditEntry` (defaulting internal calls to `system`), added secret redaction on logged commands and reasons, updated `AgentTools` and all 6 call sites to pass owner identity, added strict session-derived `resolveStrictAuditOwnerUid` returning `401` when unauthenticated and ignoring spoofed body/query/header owners, and made `getCommandAuditLog` fail closed while preserving historical ownerless entries without exposing them to normal users. |
| Cross-User Engineering Bus Disclosure | `server/engineering/types.ts`, `server/engineering/communication/bus.ts`, `server/orchestrator.ts`, `server/routes/engineering.ts` | 730 | `StructuredBusMessage` carried no `ownerUid`; orchestrator published inter-agent messages without owner attribution; and `GET /api/engineering/bus` returned global `listRecent(80)` or arbitrary `?runId=` messages across users with no standalone `401` guard. | Medium/High (cross-user inter-agent messages, run IDs, and results exposure) | Fixed | Added optional `ownerUid` to `StructuredBusMessage` (preserving legacy records), defaulted internal/unspecified publishes to `'system'`, passed `ownerUid` from all 3 `orchestrator.ts` publish sites, updated `listForRun` and `listRecent` to fail closed on blank owners and filter strictly by `ownerUid`, and enforced `resolveStrictEngineeringOwnerUid` (`401` unauth, clamped `limit`) in `GET /api/engineering/bus`. |
| Cross-User Engineering Overview Exposure | `server/orchestrator.ts`, `server/engineering/core.ts`, `server/routes/engineering.ts` | 117, 133, 862–870 | `listActiveRunIds()` and `listPausedRunIds()` returned all users' active/paused run IDs globally, and `buildDashboardOverview` queried `listIncidents({ limit: 500 })` without `ownerUid`, exposing aggregate incident counts and run identifiers across users. | Medium (cross-user run ID and incident metadata disclosure) | Fixed | Added optional `ownerUid` strict filtering (fail-closed on blank) to `listActiveRunIds` and `listPausedRunIds`, passed `ownerUid` into `listIncidents` inside `buildDashboardOverview`, and enforced strict session-derived `ownerUid` (`401` without session) on `GET /api/engineering/overview`. |

### Safeguards Verified
| Area | File | How It's Protected |
|---|---|---|
| API Authentication & Sessions | `server.ts`, `server/security.ts` | Signed session tokens, boot challenge + cookie exchange, CSRF protection, Host allowlist, same-origin checks, and `401`/`403` enforcement on `/api/*`. |
| Error Intelligence & Logs | `server/routes/intelligence.ts`, `server/errorIntelligenceVault.ts` | Strict `ownerUid` derived from verified session on `/logs`, `/export`, `/gemini-package`, and error vault operations (`401` without session, `404` on cross-user ID lookups). |
| Global Chat & Orchestration | `server/routes/globalChat.ts`, `server/orchestrator.ts` | Owner checks enforced on active runs, SSE replay, bus inspection, report/telemetry endpoints, and run controls (`cancel`, `pause`, `resume-live`, `live-note`). |
| Providers & Credential Vault | `server/providers.ts`, `server/routes/zkVault.ts`, `server/zeroKnowledgeVault.ts` | Server-side key handling, 100-key pool limit per provider, encrypted storage (`enc:v3` / ZK Vault), UID-isolated rotation, and zero hardcoded secrets in `src/` or `server/`. |
| Firestore Security Rules | `firestore.rules`, `eslint.config.mjs` | Passes `@firebase/eslint-plugin-security-rules` with zero errors; per-user `/users/{userId}` isolation rules intact (not deployed during this audit). |
| Dependencies | `package.json`, `bun.lock` | `bun audit` checked 496 packages and reported 0 vulnerabilities. |

### Items Requiring Follow-Up (Not Modified During This Audit)
- Shared engineering catalog registries in `buildDashboardOverview` (`skills`, `learnings`, `workflows`, `evaluations`, `qualityGates`) remain workspace-wide catalogs without per-user `ownerUid` partitioning; they were intentionally left unmodified to preserve existing engineering behavior.
- Live Firebase Google sign-in, real Firestore cloud round-trips, and production Cloud Run behavior with real external AI API keys were not executed in this sandboxed audit environment.

## PoC Verification

### Multi-User Isolation on `/api/agent/audit`

#### Summary
| Field | Value |
|---|---|
| Issue Type | Cross-User Audit Log Disclosure / Missing Owner Attribution |
| Impact | Medium/High |
| Affected File | `server/agent.ts:121-175`, `server/routes/agent.ts:42-595` |
| Test Scenario | Unauthenticated `GET /api/agent/audit`, cross-user reads between Alice (`uid-alice-iso`), Bob (`uid-bob-iso`), `local`, and internal `system` entries, spoofed `?ownerUid=` / `X-Minato-Uid` headers (including from an `admin` session), secret-bearing blocked command, and historical entry without `ownerUid`. |

#### How It Was Fixed
Every `AgentTools` instance now stores a normalized `ownerUid` (defaulting to `'system'` for internal callers), `recordCommandAudit` attaches `ownerUid` and redacts sensitive key patterns, `getCommandAuditLog` strictly filters by exact `ownerUid` and fails closed when blank/omitted, and `/api/agent/audit` plus `/command`, `/tests`, and `/analyze-syntax` derive owner identity solely from `req.minatoSession` (returning `401` if absent).

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Request arrives at `GET /api/agent/audit` without a valid session | Rejected with HTTP `401` by `requireApiSession` and route-level `resolveStrictAuditOwnerUid` guard |
| 2 | Alice runs `ls -1 alice-only.txt` and Bob runs `ls -1 bob-only.txt` via `POST /api/agent/command` | `recordCommandAudit` tags each record with the session's verified `ownerUid` (`uid-alice-iso` vs `uid-bob-iso`); internal calls default to `system` |
| 3 | Alice queries `GET /api/agent/audit?ownerUid=uid-bob-iso` or sends `X-Minato-Uid: uid-bob-iso` | `requireApiSession` blocks forged identity with HTTP `403`; even an `admin` session receives only `'local'` entries from `resolveStrictAuditOwnerUid` |
| 4 | Blocked command containing a secret pattern (`sk-...`) is logged | `redactSecrets` scrubs the token before storing the entry |
| 5 | Historical record lacking `ownerUid` is evaluated by `filterCommandAuditEntries` | Original record remains preserved in memory while excluded from all normal user and blank-owner queries |

#### Conclusion
**Fix Verified** — Verified by `tests/agentAuditIsolation.test.ts` (2/2 passed), `tests/security31.test.ts` (16/16 passed), full suite `npm test` (32/32 files, 249/249 tests passed), and live HTTP checks against `http://127.0.0.1:3000`.

### Multi-User Isolation on `/api/engineering/bus` and `/api/engineering/overview`

#### Summary
| Field | Value |
|---|---|
| Issue Type | Cross-User Inter-Agent Bus, Run ID & Incident Metadata Disclosure |
| Impact | Medium/High |
| Affected File | `server/engineering/types.ts`, `server/engineering/communication/bus.ts`, `server/engineering/core.ts`, `server/orchestrator.ts`, `server/routes/engineering.ts` |
| Test Scenario | Unauthenticated `GET /api/engineering/bus` and `/overview`, Alice/Bob/`local`/`system` inter-agent messages, cross-user `?runId=`, legacy ownerless persisted bus message, spoofed `?ownerUid=` / `X-Minato-Uid` (including `admin` session), and cross-user active/paused runs and incident counts. |

#### How It Was Fixed
`StructuredBusMessage` now stores `ownerUid` (defaulting internal publishes to `'system'`), `orchestrator.ts` passes `ownerUid` on every bus publish and filters `listActiveRunIds(ownerUid)` / `listPausedRunIds(ownerUid)`, `core.buildDashboardOverview` passes `ownerUid` to `listIncidents`, and `server/routes/engineering.ts` enforces `resolveStrictEngineeringOwnerUid` (`401` when unauthenticated, never trusting client `body`, `query`, or `x-minato-uid`) on both endpoints.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Request hits `GET /api/engineering/bus` or `/api/engineering/overview` without a valid session | Rejected with HTTP `401` by `requireApiSession` and `resolveStrictEngineeringOwnerUid` |
| 2 | Alice and Bob publish bus messages and hold separate active/paused runs and incidents | Each record is tagged with its verified `ownerUid`; internal messages default to `system` |
| 3 | Alice requests Bob's `?runId=` or lists recent bus messages | `listForRun(runId, ownerUid)` / `listRecent(limit, ownerUid)` return only Alice's records |
| 4 | Spoofed `?ownerUid=alice` or `X-Minato-Uid: alice` is sent | Blocked with HTTP `403` by `requireApiSession`; even an `admin` session stays locked to `'local'` |
| 5 | Legacy ownerless bus record exists in persisted storage | Preserved untouched on disk while excluded from normal user queries |

#### Conclusion
**Fix Verified** — Verified by `tests/engineeringIsolation.test.ts` (1/1 passed), full suite `npm test` (32/32 files, 249/249 tests passed), TypeScript (`tsc --noEmit`), ESLint (`eslint .`), Vite build, and live HTTP checks against `http://127.0.0.1:3000` (`401` unauth, `200` auth, `403` spoofed query/header).

