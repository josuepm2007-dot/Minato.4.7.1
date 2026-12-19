// Ensure unit tests start in a deterministic local-host baseline instead of inheriting
// outer sandbox Cloud Run variables (K_SERVICE / CLOUD_RUN_JOB).
// Cloud Run fail-closed behavior is explicitly tested in tests/credentialAudit.test.ts.
delete process.env.K_SERVICE;
delete process.env.CLOUD_RUN_JOB;
delete process.env.MINATO_VAULT_SECRET;
delete process.env.MINATO_VAULT_DURABLE;
