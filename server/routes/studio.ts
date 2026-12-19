import { Router } from 'express';
import type { KnowledgeIndex } from '../capabilities/knowledgeIndex.ts';
import type { CommunityQuotaManager } from '../community/quotaManager.ts';
import type { GlobalOrchestrator } from '../orchestrator.ts';
import type { ProviderRegistry } from '../providers.ts';
import {
  listProviderAdapters,
  type ProviderScorecardSummary,
} from '../providers/adapters.ts';
import { resolveOwnerUid } from '../security.ts';
import type { StudioStore } from '../studioStore.ts';
import type { MemoryScope, MemoryTier } from '../types.ts';
import {
  memoryCreateSchema,
  memoryUpdateSchema,
  parseWithSchema,
  studioSettingsUpdateSchema,
} from '../validation.ts';

export function createStudioRouter(
  studioStore: StudioStore,
  orchestrator: GlobalOrchestrator,
  providers?: ProviderRegistry,
  communityQuota?: CommunityQuotaManager,
  knowledgeIndex?: KnowledgeIndex
): Router {
  const router = Router();

  // --- Studio Settings ---
  router.get('/settings', (req, res) => {
    const ownerUid = resolveOwnerUid(req);
    res.json({ settings: studioStore.getSettings(ownerUid) });
  });

  router.patch('/settings', (req, res) => {
    try {
      const ownerUid = resolveOwnerUid(req);
      const parsed = parseWithSchema(studioSettingsUpdateSchema, req.body || {});
      const settings = studioStore.updateSettings(parsed, ownerUid);
      res.json({ settings });
    } catch (err: unknown) {
      res.status(400).json({
        error: err instanceof Error ? err.message : String(err),
      });
    }
  });

  // --- Documents Library ---
  router.get('/documents', (req, res) => {
    const ownerUid = resolveOwnerUid(req);
    const q = typeof req.query.q === 'string' ? req.query.q : '';
    res.json({ documents: studioStore.listDocuments(q, ownerUid) });
  });

  router.delete('/documents/:id', (req, res) => {
    const ownerUid = resolveOwnerUid(req);
    const ok = studioStore.deleteDocument(req.params.id, ownerUid);
    if (!ok) {
      res.status(404).json({ error: 'Documento no encontrado.' });
      return;
    }
    knowledgeIndex?.removeSource(`doc:${req.params.id}`, ownerUid);
    res.json({ ok: true, documents: studioStore.listDocuments('', ownerUid) });
  });

  // --- Scoped Memory ---
  router.get('/memory', (req, res) => {
    const ownerUid = resolveOwnerUid(req);
    const scope =
      typeof req.query.scope === 'string' && req.query.scope
        ? (req.query.scope as MemoryScope)
        : undefined;
    const tier =
      typeof req.query.tier === 'string' && req.query.tier
        ? (req.query.tier as MemoryTier)
        : undefined;
    const scopeId =
      typeof req.query.scopeId === 'string' ? req.query.scopeId : undefined;
    const q = typeof req.query.q === 'string' ? req.query.q : undefined;
    res.json({ items: studioStore.listMemory({ scope, scopeId, tier, q, ownerUid }) });
  });

  router.get('/memory/search', (req, res) => {
    const ownerUid = resolveOwnerUid(req);
    const q = typeof req.query.q === 'string' ? req.query.q : '';
    const scope =
      typeof req.query.scope === 'string' && req.query.scope
        ? (req.query.scope as MemoryScope)
        : undefined;
    const tier =
      typeof req.query.tier === 'string' && req.query.tier
        ? (req.query.tier as MemoryTier)
        : undefined;
    const scopeId =
      typeof req.query.scopeId === 'string' ? req.query.scopeId : undefined;
    const results = studioStore.searchMemory(q, {
      scope,
      scopeId,
      tier,
      limit: 25,
      ownerUid,
    });
    res.json({ results });
  });

  router.post('/memory', (req, res) => {
    try {
      const ownerUid = resolveOwnerUid(req);
      const parsed = parseWithSchema(memoryCreateSchema, req.body || {});
      const item = studioStore.addMemory({
        ownerUid,
        scope: parsed.scope,
        scopeId: parsed.scopeId || (parsed.scope === 'global' ? 'global' : ''),
        tier: parsed.tier,
        title: parsed.title,
        content: parsed.content,
        tags: parsed.tags,
        sourceAgentId: parsed.sourceAgentId,
        pinned: parsed.pinned,
      });
      res.json({ item });
    } catch (err: unknown) {
      res.status(400).json({
        error: err instanceof Error ? err.message : String(err),
      });
    }
  });

  router.patch('/memory/:id', (req, res) => {
    try {
      const ownerUid = resolveOwnerUid(req);
      const parsed = parseWithSchema(memoryUpdateSchema, req.body || {});
      const item = studioStore.updateMemory(req.params.id, parsed, ownerUid);
      if (!item) {
        res.status(404).json({ error: 'Elemento de memoria no encontrado.' });
        return;
      }
      res.json({ item });
    } catch (err: unknown) {
      res.status(400).json({
        error: err instanceof Error ? err.message : String(err),
      });
    }
  });

  router.delete('/memory/:id', (req, res) => {
    const ownerUid = resolveOwnerUid(req);
    const ok = studioStore.deleteMemory(req.params.id, ownerUid);
    if (!ok) {
      res.status(404).json({ error: 'Elemento de memoria no encontrado.' });
      return;
    }
    res.json({ ok: true });
  });

  // --- Tasks Center ---
  router.get('/tasks', (req, res) => {
    const ownerUid = resolveOwnerUid(req);
    res.json({ tasks: studioStore.listTasks(100, ownerUid) });
  });

  router.post('/tasks/:id/cancel', (req, res) => {
    const ownerUid = resolveOwnerUid(req);
    const task = studioStore.getTask(req.params.id, ownerUid);
    if (!task) {
      res.status(404).json({ error: 'Tarea no encontrada.' });
      return;
    }
    const runId = typeof task.meta?.runId === 'string' ? task.meta.runId : '';
    if (runId) {
      orchestrator.cancelRun(runId);
    }
    const updated = studioStore.upsertTask({
      ...task,
      ownerUid,
      status: 'cancelled',
      finishedAt: new Date().toISOString(),
      durationMs: Date.now() - Date.parse(task.startedAt),
      error: 'Cancelada desde el Centro de Tareas.',
    });
    res.json({ task: updated });
  });

  // --- AI Consumption, Quotas & Operational Telemetry ---
  router.get('/studio/usage', (req, res) => {
    const ownerUid = resolveOwnerUid(req);
    const publicProviders = providers ? providers.listPublic(ownerUid) : [];
    const summary = orchestrator.getUsageTracker().getSummarySnapshot(publicProviders, ownerUid);
    res.json(summary);
  });

  router.get('/studio/operational-stats', (_req, res) => {
    res.json({
      stats: orchestrator.getUsageTracker().getOperationalStats(),
    });
  });

  router.post('/studio/favorites', (req, res) => {
    const ownerUid = resolveOwnerUid(req);
    const modelKey = typeof req.body?.modelKey === 'string' ? req.body.modelKey.trim() : '';
    if (!modelKey) {
      res.status(400).json({ error: 'modelKey es obligatorio.' });
      return;
    }
    const settings = studioStore.toggleFavoriteModel(modelKey, ownerUid);
    res.json({ favoriteModels: settings.favoriteModels || [], settings });
  });

  router.get('/studio/scorecards', (req, res) => {
    const ownerUid = resolveOwnerUid(req);
    const publicProviders = providers ? providers.listPublic(ownerUid) : [];
    const summary = orchestrator.getUsageTracker().getSummarySnapshot(publicProviders, ownerUid);
    const byProv = new Map(summary.byProvider.map((p) => [p.providerName, p]));
    const scorecards: ProviderScorecardSummary[] = publicProviders.map((p) => {
      const stat = byProv.get(p.name);
      const requests = stat?.requests || 0;
      const errors = stat?.errors || 0;
      const availabilityPct =
        requests > 0 ? Number((((requests - errors) / requests) * 100).toFixed(1)) : 100;
      const avgLatencyMs = stat?.avgLatencyMs || 0;
      const latencyPenalty = avgLatencyMs > 0 ? Math.min(25, avgLatencyMs / 250) : 0;
      const score = Number(Math.max(0, availabilityPct - latencyPenalty).toFixed(1));
      return {
        providerName: p.name,
        tier: p.accessTier || 'free',
        capabilities: p.capabilities || [],
        availabilityPct,
        avgLatencyMs,
        requests,
        errors,
        score,
      };
    });
    res.json({
      scorecards: scorecards.sort((a, b) => b.score - a.score || b.requests - a.requests),
      adapters: listProviderAdapters(),
    });
  });

  router.get('/studio/community-quota', (req, res) => {
    if (!providers || !communityQuota) {
      res.status(503).json({ error: 'Administrador de cuotas no disponible.' });
      return;
    }
    const actorKey = communityQuota.resolveActorKey(req);
    const snapshot = communityQuota.getStatusSnapshot(actorKey, providers);
    res.json({
      quota: snapshot,
      communityQuota: snapshot,
    });
  });

  return router;
}
