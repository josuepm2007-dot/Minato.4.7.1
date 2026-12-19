import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { redactSecrets, sanitizeForExport } from './cryptoVault.ts';
import type {
  AiErrorCategory,
  ExecutionHistoryEntry,
  ExecutionHistorySummary,
  ExecutionOutcome,
  ExecutionProviderSwitch,
  ExecutionSeverity,
  ExecutionSource,
  ExecutionStatus,
  ExecutionTimelineEvent,
  StructuredErrorDiagnosis,
} from './types.ts';

const MAX_HISTORY_ENTRIES = 1500;
const MAX_TIMELINE_EVENTS = 25;

export const ALL_EXECUTION_STATUSES: ExecutionStatus[] = [
  'pending',
  'queued',
  'analyzing',
  'running',
  'waiting_response',
  'completed',
  'completed_with_warnings',
  'recovering',
  'retrying',
  'failed',
  'blocked',
  'cancelled',
  'success',
  'recovered',
];

export const ALL_EXECUTION_SEVERITIES: ExecutionSeverity[] = [
  'info',
  'warning',
  'recoverable_error',
  'critical_error',
  'blocking_error',
];

export const ALL_EXECUTION_SOURCES: ExecutionSource[] = [
  'chat',
  'global_chat',
  'live_studio',
  'repair',
  'workflow',
  'agent',
  'research',
];

const ACTIVE_STATUSES = new Set<ExecutionStatus>([
  'pending',
  'queued',
  'analyzing',
  'running',
  'waiting_response',
  'recovering',
  'retrying',
]);

const GOOD_STATUSES = new Set<ExecutionStatus>([
  'success',
  'recovered',
  'completed',
  'completed_with_warnings',
]);

export interface RecordExecutionHistoryInput {
  id?: string;
  ownerUid?: string;
  timestamp?: string;
  finishedAt?: string;
  source: ExecutionSource;
  runId?: string;
  sessionId?: string;
  taskId?: string;
  agentId?: string;
  agentName: string;
  operation: string;
  stage?: string;
  projectPath?: string;
  componentOrFile?: string;
  providerName: string;
  modelId: string;
  initialProviderName?: string;
  initialModelId?: string;
  status: ExecutionStatus;
  severity?: ExecutionSeverity;
  durationMs?: number;
  retries?: number;
  keyRotations?: number;
  providerSwitches?: ExecutionProviderSwitch[];
  recovered?: boolean;
  originalError?: string;
  originalErrorCategory?: AiErrorCategory;
  finalError?: string;
  recoverySummary?: string;
  diagnosis?: Partial<StructuredErrorDiagnosis>;
  timelineMessage?: string;
  metadata?: Record<string, string | number | boolean>;
}

export interface ExecutionHistoryFilter {
  ownerUid?: string;
  outcome?: ExecutionOutcome;
  status?: ExecutionStatus;
  severity?: ExecutionSeverity;
  source?: ExecutionSource;
  agentName?: string;
  providerName?: string;
  modelId?: string;
  projectPath?: string;
  runId?: string;
  dateFrom?: string;
  dateTo?: string;
  search?: string;
  limit?: number;
  page?: number;
  pageSize?: number;
}

export interface ExecutionHistoryPagedResult {
  entries: ExecutionHistoryEntry[];
  totalCount: number;
  page: number;
  pageSize: number;
}

function deriveOutcome(status: ExecutionStatus): ExecutionOutcome {
  if (GOOD_STATUSES.has(status)) return 'good';
  if (ACTIVE_STATUSES.has(status)) return 'active';
  return 'bad';
}

function deriveSeverity(params: {
  explicit?: ExecutionSeverity;
  status: ExecutionStatus;
  hasRecoverySignals: boolean;
  errorCategory?: AiErrorCategory;
  hasError: boolean;
}): ExecutionSeverity {
  if (params.explicit) return params.explicit;
  if (params.status === 'blocked') return 'blocking_error';
  if (params.status === 'failed') return 'critical_error';
  if (params.status === 'cancelled') return 'warning';
  if (params.status === 'recovering' || params.status === 'retrying') return 'recoverable_error';
  if (params.status === 'completed_with_warnings') return 'warning';
  if (params.status === 'recovered' || (params.hasRecoverySignals && params.hasError)) {
    return 'recoverable_error';
  }
  if (params.hasError) {
    return params.errorCategory === 'rate_limit' ||
      params.errorCategory === 'timeout' ||
      params.errorCategory === 'connection_error'
      ? 'recoverable_error'
      : 'warning';
  }
  return 'info';
}

function inferDiagnosisCopy(
  category: string,
  providerName: string,
  modelId: string,
  status: ExecutionStatus
): {
  errorCode: string;
  humanSummary: string;
  technicalCause: string;
  impact: string;
  suggestedAction: string;
  canRetryAutomatically: boolean;
} {
  switch (category) {
    case 'rate_limit':
      return {
        errorCode: 'ERR_PROVIDER_RATE_LIMIT',
        humanSummary: `El proveedor ${providerName} alcanzó su límite temporal de solicitudes.`,
        technicalCause: `HTTP 429 / saturación de cuota por minuto en ${providerName}/${modelId}.`,
        impact: status === 'recovered' ? 'Degradación temporal; resuelto con rotación o fallback.' : 'Retraso o interrupción de respuesta.',
        suggestedAction: 'Agregar claves de respaldo en KeyPoolManager o habilitar fallback automático.',
        canRetryAutomatically: true,
      };
    case 'quota_exhausted':
      return {
        errorCode: 'ERR_PROVIDER_QUOTA_EXHAUSTED',
        humanSummary: `Se agotó el saldo o cuota disponible en ${providerName}.`,
        technicalCause: `Respuesta de cuota/créditos insuficientes en ${providerName}/${modelId}.`,
        impact: status === 'recovered' ? 'Desviado hacia proveedor alternativo.' : 'No se pudo completar con el proveedor elegido.',
        suggestedAction: 'Revisar facturación/cuota del proveedor o usar otro proveedor activo.',
        canRetryAutomatically: true,
      };
    case 'invalid_key':
      return {
        errorCode: 'ERR_PROVIDER_AUTH_INVALID',
        humanSummary: `La credencial configurada para ${providerName} es inválida o fue revocada.`,
        technicalCause: `HTTP 401/403 o clave rechazada al autenticar contra ${providerName}.`,
        impact: 'La clave quedó aislada para evitar fallos repetidos.',
        suggestedAction: 'Actualizar o reemplazar la API Key afectada en Proveedores.',
        canRetryAutomatically: false,
      };
    case 'model_unavailable':
      return {
        errorCode: 'ERR_MODEL_UNAVAILABLE',
        humanSummary: `El modelo ${modelId} no está disponible o fue retirado en ${providerName}.`,
        technicalCause: `HTTP 404/410 o identificador de modelo inexistente en el endpoint de ${providerName}.`,
        impact: 'Destino marcado en enfriamiento o bloqueo permanente según código HTTP.',
        suggestedAction: 'Seleccionar un modelo vigente para este proveedor o usar selección automática.',
        canRetryAutomatically: true,
      };
    case 'context_too_large':
      return {
        errorCode: 'ERR_CONTEXT_OVERFLOW',
        humanSummary: `El contexto enviado excedió la ventana máxima de tokens de ${modelId}.`,
        technicalCause: `Payload excede el límite de contexto soportado por ${providerName}/${modelId}.`,
        impact: status === 'recovered' ? 'Compactado o redirigido a un modelo con mayor contexto.' : 'Solicitud rechazada antes de generar salida.',
        suggestedAction: 'Reducir archivos adjuntos o priorizar un modelo con mayor ventana de contexto.',
        canRetryAutomatically: true,
      };
    case 'timeout':
      return {
        errorCode: 'ERR_STREAM_TIMEOUT',
        humanSummary: `Se agotó el tiempo de espera sin recibir respuesta completa de ${providerName}.`,
        technicalCause: `Timeout de primer token (TTFB) o inactividad de stream en ${providerName}/${modelId}.`,
        impact: status === 'recovered' ? 'Continuado o recuperado mediante reintento.' : 'Ejecución abortada por latencia excesiva.',
        suggestedAction: 'Reintentar o delegar a un proveedor más rápido para esta carga.',
        canRetryAutomatically: true,
      };
    case 'connection_error':
      return {
        errorCode: 'ERR_NETWORK_STREAM',
        humanSummary: `Error de conexión o corte de stream con ${providerName}.`,
        technicalCause: `Interrupción de transporte HTTP/SSE o rechazo de red hacia ${providerName}.`,
        impact: status === 'recovered' ? 'Stream retomado con avance parcial preservado.' : 'Canal interrumpido antes de completar.',
        suggestedAction: 'Verificar conectividad de red o endpoint personalizado del proveedor.',
        canRetryAutomatically: true,
      };
    case 'user_cancelled':
      return {
        errorCode: 'ERR_USER_CANCELLED',
        humanSummary: 'La ejecución fue detenida manualmente por el usuario.',
        technicalCause: 'AbortSignal activado mediante cancelación explícita del operador.',
        impact: 'Tarea detenida de forma controlada; checkpoints previos conservados.',
        suggestedAction: 'Reanudar desde checkpoint si deseas continuar la tarea.',
        canRetryAutomatically: false,
      };
    case 'internal_abort':
      return {
        errorCode: 'ERR_DEPENDENCY_OR_ABORT',
        humanSummary:
          status === 'blocked'
            ? 'Paso bloqueado porque una dependencia previa no se completó.'
            : 'Ejecución abortada internamente durante la coordinación.',
        technicalCause:
          status === 'blocked'
            ? 'Fallo o cancelación en nodo upstream dentro del grafo DAG.'
            : 'Cancelación interna propagada por el orquestador.',
        impact: status === 'blocked' ? 'Nodo omitido para evitar trabajo inconsistente.' : 'Interrupción interna.',
        suggestedAction: 'Corregir o reintentar primero el agente/paso dependiente que falló.',
        canRetryAutomatically: false,
      };
    default:
      return {
        errorCode: status === 'blocked' ? 'ERR_EXECUTION_BLOCKED' : 'ERR_EXECUTION_FAILURE',
        humanSummary:
          status === 'completed_with_warnings'
            ? 'Ejecución completada con advertencias técnicas.'
            : status === 'blocked'
              ? 'Ejecución bloqueada por una precondición o dependencia incumplida.'
              : 'Se produjo un error técnico durante la ejecución.',
        technicalCause: `Incidencia reportada por ${providerName}/${modelId} en etapa de ejecución.`,
        impact: status === 'recovered' ? 'Resuelto mediante estrategia de recuperación.' : 'Resultado parcial o fallido.',
        suggestedAction: 'Revisar el error técnico original y validar la configuración del módulo.',
        canRetryAutomatically: status !== 'blocked' && status !== 'cancelled',
      };
  }
}

export function buildStructuredDiagnosis(params: {
  source: ExecutionSource;
  stage: string;
  operation: string;
  status: ExecutionStatus;
  initialProviderName?: string;
  initialModelId?: string;
  providerName: string;
  modelId: string;
  originalError?: string;
  originalErrorCategory?: AiErrorCategory;
  finalError?: string;
  retries: number;
  keyRotations: number;
  providerSwitches: ExecutionProviderSwitch[];
  recovered: boolean;
  recoverySummary?: string;
  explicit?: Partial<StructuredErrorDiagnosis>;
}): StructuredErrorDiagnosis | undefined {
  const rawErr =
    params.explicit?.rawOriginalError?.trim() ||
    params.originalError?.trim() ||
    params.finalError?.trim() ||
    '';

  const shouldBuild =
    Boolean(rawErr) ||
    Boolean(params.explicit) ||
    params.status === 'failed' ||
    params.status === 'blocked' ||
    params.status === 'cancelled' ||
    params.status === 'recovering' ||
    params.status === 'retrying' ||
    params.status === 'completed_with_warnings' ||
    params.recovered;

  if (!shouldBuild) {
    return undefined;
  }

  const category =
    params.explicit?.errorCategory ||
    params.originalErrorCategory ||
    (params.status === 'blocked'
      ? 'blocked_dependency'
      : params.status === 'cancelled'
        ? 'user_cancelled'
        : 'unknown');

  const originProvider =
    params.explicit?.originProvider || params.initialProviderName || params.providerName || '-';
  const originModel =
    params.explicit?.originModel || params.initialModelId || params.modelId || '-';

  const inferred = inferDiagnosisCopy(category, originProvider, originModel, params.status);
  const recoveryAttempted =
    params.explicit?.recoveryAttempted ??
    (params.retries > 0 ||
      params.keyRotations > 0 ||
      params.providerSwitches.length > 0 ||
      params.recovered ||
      params.status === 'recovering' ||
      params.status === 'retrying');

  const recoveryResult =
    params.explicit?.recoveryResult ||
    (params.status === 'recovered' || params.recovered
      ? params.recoverySummary ||
        (params.providerSwitches.length > 0
          ? `Recuperado cambiando a ${params.providerName}/${params.modelId}.`
          : 'Recuperado exitosamente.')
      : params.status === 'recovering' || params.status === 'retrying'
        ? 'Recuperación automática en curso.'
        : recoveryAttempted
          ? `Falló tras ${params.retries} reintento(s), ${params.keyRotations} rotación(es) y ${params.providerSwitches.length} cambio(s) de proveedor.`
          : 'No se ejecutó recuperación adicional.');

  const safeRaw = redactSecrets(rawErr || params.operation || params.status).slice(0, 2000);

  return {
    errorCode: params.explicit?.errorCode || inferred.errorCode,
    errorCategory: String(category),
    humanSummary: redactSecrets(params.explicit?.humanSummary || inferred.humanSummary),
    technicalCause: redactSecrets(
      params.explicit?.technicalCause || (rawErr ? `${inferred.technicalCause} Detalle: ${rawErr.slice(0, 400)}` : inferred.technicalCause)
    ),
    originModule: params.explicit?.originModule || `${params.source}:${params.operation}`,
    affectedStage: params.explicit?.affectedStage || params.stage || params.operation,
    originProvider,
    originModel,
    impact: redactSecrets(params.explicit?.impact || inferred.impact),
    recoveryAttempted,
    recoveryResult: redactSecrets(recoveryResult),
    suggestedAction: redactSecrets(params.explicit?.suggestedAction || inferred.suggestedAction),
    canRetryAutomatically:
      params.explicit?.canRetryAutomatically ?? inferred.canRetryAutomatically,
    rawOriginalError: safeRaw,
  };
}

export class ExecutionHistoryStore {
  private readonly filePath: string;
  private entries: ExecutionHistoryEntry[] = [];
  private listeners = new Set<(entry: ExecutionHistoryEntry) => void>();

  constructor(dataRoot: string) {
    this.filePath = path.join(dataRoot, 'execution-history.json');
    this.loadFromDisk();
  }

  subscribe(listener: (entry: ExecutionHistoryEntry) => void): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  private notifyListeners(entry: ExecutionHistoryEntry): void {
    for (const listener of this.listeners) {
      try {
        listener(entry);
      } catch {
        // isolate subscriber failures
      }
    }
  }

  private loadFromDisk(): void {
    try {
      if (!fs.existsSync(this.filePath)) {
        this.entries = [];
        return;
      }
      const raw = fs.readFileSync(this.filePath, 'utf8');
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        this.entries = parsed.slice(0, MAX_HISTORY_ENTRIES) as ExecutionHistoryEntry[];
      } else {
        this.entries = [];
      }
    } catch {
      this.entries = [];
    }
  }

  private saveToDisk(): void {
    try {
      fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
      const tmp = `${this.filePath}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
      fs.writeFileSync(
        tmp,
        JSON.stringify(this.entries.slice(0, MAX_HISTORY_ENTRIES), null, 2),
        'utf8'
      );
      fs.renameSync(tmp, this.filePath);
    } catch {
      // non-fatal disk persistence fallback
    }
  }

  record(input: RecordExecutionHistoryInput): ExecutionHistoryEntry {
    const id = input.id?.trim() || `exec-${crypto.randomUUID()}`;
    const existingIdx = this.entries.findIndex((e) => e.id === id);
    const existing = existingIdx >= 0 ? this.entries[existingIdx] : undefined;
    const nowIso = new Date().toISOString();

    const cleanOrigErr = input.originalError?.trim()
      ? redactSecrets(input.originalError.trim()).slice(0, 1600)
      : existing?.originalError;
    const cleanFinalErr = input.finalError?.trim()
      ? redactSecrets(input.finalError.trim()).slice(0, 1600)
      : existing?.finalError;
    const cleanRecoverySummary = input.recoverySummary?.trim()
      ? redactSecrets(input.recoverySummary.trim()).slice(0, 600)
      : undefined;

    const incomingSwitches: ExecutionProviderSwitch[] = (input.providerSwitches || []).map(
      (sw) => ({
        timestamp: sw.timestamp || nowIso,
        fromProvider: String(sw.fromProvider || '-'),
        fromModel: String(sw.fromModel || '-'),
        toProvider: String(sw.toProvider || '-'),
        toModel: String(sw.toModel || '-'),
        reason: redactSecrets(String(sw.reason || 'Fallback automático')).slice(0, 400),
        errorCategory: sw.errorCategory,
      })
    );
    const cleanSwitches =
      incomingSwitches.length > 0 ? incomingSwitches : existing?.providerSwitches || [];

    const retries = Math.max(0, Math.round(input.retries ?? existing?.retries ?? 0));
    const keyRotations = Math.max(
      0,
      Math.round(input.keyRotations ?? existing?.keyRotations ?? 0)
    );

    let status: ExecutionStatus = input.status;
    const hadRecoverySignals =
      Boolean(input.recovered) ||
      Boolean(cleanOrigErr) ||
      retries > 0 ||
      keyRotations > 0 ||
      cleanSwitches.length > 0;

    if (
      (status === 'success' || status === 'completed') &&
      (Boolean(cleanOrigErr) || Boolean(input.recovered) || cleanSwitches.length > 0)
    ) {
      status = 'recovered';
    }

    const recovered =
      status === 'recovered' ||
      (hadRecoverySignals &&
        status !== 'failed' &&
        status !== 'blocked' &&
        status !== 'cancelled' &&
        !ACTIVE_STATUSES.has(status));

    const outcome = deriveOutcome(status);
    const origErrorCat = input.originalErrorCategory || existing?.originalErrorCategory;
    const severity = deriveSeverity({
      explicit: input.severity,
      status,
      hasRecoverySignals: hadRecoverySignals,
      errorCategory: origErrorCat,
      hasError: Boolean(cleanOrigErr || cleanFinalErr),
    });

    const stage = input.stage || existing?.stage || input.operation;
    const initialProviderName =
      input.initialProviderName || existing?.initialProviderName || input.providerName;
    const initialModelId = input.initialModelId || existing?.initialModelId || input.modelId;

    const computedRecoverySummary =
      cleanRecoverySummary ||
      (recovered
        ? cleanSwitches.length > 0
          ? `Recuperado mediante cambio de proveedor (${cleanSwitches[0].fromProvider} → ${input.providerName})`
          : retries > 0
            ? `Recuperado tras ${retries} reintento(s)`
            : keyRotations > 0
              ? `Recuperado tras ${keyRotations} rotación(es) de API Key`
              : existing?.recoverySummary
        : existing?.recoverySummary);

    const diagnosis = buildStructuredDiagnosis({
      source: input.source,
      stage,
      operation: input.operation,
      status,
      initialProviderName,
      initialModelId,
      providerName: String(input.providerName || '-'),
      modelId: String(input.modelId || '-'),
      originalError: cleanOrigErr,
      originalErrorCategory: origErrorCat,
      finalError: cleanFinalErr,
      retries,
      keyRotations,
      providerSwitches: cleanSwitches,
      recovered,
      recoverySummary: computedRecoverySummary,
      explicit: input.diagnosis,
    });

    const prevTimeline = Array.isArray(existing?.timeline) ? existing.timeline : [];
    const timelineMsg = redactSecrets(
      input.timelineMessage?.trim() ||
        (status === 'recovering' || status === 'retrying'
          ? cleanOrigErr || `Intentando recuperación (${input.providerName}/${input.modelId})`
          : status === 'failed' || status === 'blocked' || status === 'cancelled'
            ? cleanFinalErr || cleanOrigErr || `Estado: ${status}`
            : recovered && computedRecoverySummary
              ? computedRecoverySummary
              : `Estado: ${status} (${input.providerName}/${input.modelId})`)
    ).slice(0, 320);
    const lastEv = prevTimeline[prevTimeline.length - 1];
    const shouldAppendTimeline =
      !lastEv ||
      lastEv.status !== status ||
      lastEv.message !== timelineMsg ||
      lastEv.providerName !== String(input.providerName || '-');
    const timeline: ExecutionTimelineEvent[] = shouldAppendTimeline
      ? [
          ...prevTimeline,
          {
            timestamp: nowIso,
            status,
            stage,
            severity,
            message: timelineMsg,
            providerName: String(input.providerName || '-'),
            modelId: String(input.modelId || '-'),
          },
        ].slice(-MAX_TIMELINE_EVENTS)
      : prevTimeline;

    const sanitizedMeta = input.metadata
      ? (sanitizeForExport(input.metadata) as Record<string, string | number | boolean>)
      : existing?.metadata;

    const isTerminal = !ACTIVE_STATUSES.has(status);
    const entry: ExecutionHistoryEntry = {
      id,
      ownerUid: input.ownerUid?.trim() || existing?.ownerUid || 'local',
      timestamp: existing?.timestamp || input.timestamp || nowIso,
      finishedAt: isTerminal ? input.finishedAt || nowIso : input.finishedAt,
      source: input.source,
      runId: input.runId ?? existing?.runId,
      sessionId: input.sessionId ?? existing?.sessionId,
      taskId: input.taskId ?? existing?.taskId,
      agentId: input.agentId ?? existing?.agentId,
      agentName: String(input.agentName || existing?.agentName || 'Sistema'),
      operation: redactSecrets(String(input.operation || 'execution')).slice(0, 200),
      stage,
      projectPath: input.projectPath ?? existing?.projectPath,
      componentOrFile: input.componentOrFile
        ? redactSecrets(input.componentOrFile).slice(0, 260)
        : existing?.componentOrFile,
      providerName: String(input.providerName || '-'),
      modelId: String(input.modelId || '-'),
      initialProviderName,
      initialModelId,
      outcome,
      status,
      severity,
      durationMs: Math.max(0, Math.round(input.durationMs ?? 0)),
      retries,
      keyRotations,
      providerSwitches: cleanSwitches,
      recovered,
      originalError: cleanOrigErr,
      originalErrorCategory: origErrorCat,
      finalError: cleanFinalErr,
      recoverySummary: computedRecoverySummary,
      diagnosis,
      timeline,
      metadata: sanitizedMeta,
    };

    if (existingIdx >= 0) {
      this.entries[existingIdx] = entry;
    } else {
      this.entries.unshift(entry);
    }
    if (this.entries.length > MAX_HISTORY_ENTRIES) {
      this.entries = this.entries.slice(0, MAX_HISTORY_ENTRIES);
    }
    this.saveToDisk();
    this.notifyListeners(entry);
    return entry;
  }

  private scopeEntries(ownerUid?: string): ExecutionHistoryEntry[] {
    const uid = ownerUid?.trim();
    if (!uid || uid === '*') {
      return this.entries;
    }
    return this.entries.filter((e) => (e.ownerUid || 'local') === uid);
  }

  private applyFilters(filter: ExecutionHistoryFilter = {}): ExecutionHistoryEntry[] {
    let items = this.scopeEntries(filter.ownerUid);

    if (filter.outcome) {
      items = items.filter((e) => e.outcome === filter.outcome);
    }
    if (filter.status) {
      items = items.filter((e) => e.status === filter.status);
    }
    if (filter.severity) {
      items = items.filter((e) => (e.severity || 'info') === filter.severity);
    }
    if (filter.source) {
      items = items.filter((e) => e.source === filter.source);
    }
    if (filter.agentName) {
      const target = filter.agentName.toLowerCase();
      items = items.filter((e) => e.agentName.toLowerCase() === target);
    }
    if (filter.providerName) {
      const target = filter.providerName.toLowerCase();
      items = items.filter(
        (e) =>
          e.providerName.toLowerCase() === target ||
          e.initialProviderName?.toLowerCase() === target
      );
    }
    if (filter.modelId) {
      const target = filter.modelId.toLowerCase();
      items = items.filter(
        (e) =>
          e.modelId.toLowerCase() === target || e.initialModelId?.toLowerCase() === target
      );
    }
    if (filter.projectPath) {
      const target = filter.projectPath.trim().toLowerCase();
      items = items.filter((e) => (e.projectPath || '').toLowerCase() === target);
    }
    if (filter.runId) {
      const target = filter.runId.trim();
      items = items.filter((e) => e.runId === target);
    }
    if (filter.dateFrom) {
      const fromMs = Date.parse(filter.dateFrom);
      if (Number.isFinite(fromMs)) {
        items = items.filter((e) => Date.parse(e.timestamp) >= fromMs);
      }
    }
    if (filter.dateTo) {
      const rawTo = filter.dateTo.trim();
      const normalizedTo = /^\d{4}-\d{2}-\d{2}$/.test(rawTo)
        ? `${rawTo}T23:59:59.999Z`
        : rawTo;
      const toMs = Date.parse(normalizedTo);
      if (Number.isFinite(toMs)) {
        items = items.filter((e) => Date.parse(e.timestamp) <= toMs);
      }
    }
    if (filter.search) {
      const q = filter.search.trim().toLowerCase();
      if (q) {
        items = items.filter((e) =>
          [
            e.agentName,
            e.operation,
            e.stage || '',
            e.projectPath || '',
            e.componentOrFile || '',
            e.providerName,
            e.modelId,
            e.runId || '',
            e.originalError || '',
            e.finalError || '',
            e.recoverySummary || '',
            e.diagnosis?.humanSummary || '',
            e.diagnosis?.errorCode || '',
          ]
            .join(' ')
            .toLowerCase()
            .includes(q)
        );
      }
    }

    return items;
  }

  list(filter: ExecutionHistoryFilter = {}): ExecutionHistoryEntry[] {
    const items = this.applyFilters(filter);
    const limit = Math.max(1, Math.min(500, filter.limit ?? 200));
    return items.slice(0, limit);
  }

  listPaged(filter: ExecutionHistoryFilter = {}): ExecutionHistoryPagedResult {
    const items = this.applyFilters(filter);
    const totalCount = items.length;
    const pageSize = Math.max(1, Math.min(200, filter.pageSize ?? filter.limit ?? 50));
    const maxPage = Math.max(1, Math.ceil(totalCount / pageSize));
    const page = Math.max(1, Math.min(maxPage, filter.page ?? 1));
    const start = (page - 1) * pageSize;
    return {
      entries: items.slice(start, start + pageSize),
      totalCount,
      page,
      pageSize,
    };
  }

  getSummary(ownerUid?: string): ExecutionHistorySummary {
    const items = this.scopeEntries(ownerUid);
    const total = items.length;
    const good = items.filter((e) => e.outcome === 'good').length;
    const bad = items.filter((e) => e.outcome === 'bad').length;
    const active = items.filter((e) => e.outcome === 'active').length;
    const success = items.filter(
      (e) => e.status === 'success' || e.status === 'completed'
    ).length;
    const recovered = items.filter((e) => e.status === 'recovered').length;
    const completedWithWarnings = items.filter(
      (e) => e.status === 'completed_with_warnings'
    ).length;
    const failed = items.filter((e) => e.status === 'failed').length;
    const blocked = items.filter((e) => e.status === 'blocked').length;
    const cancelled = items.filter((e) => e.status === 'cancelled').length;
    const totalRetries = items.reduce((acc, e) => acc + (e.retries || 0), 0);
    const totalProviderSwitches = items.reduce(
      (acc, e) => acc + (e.providerSwitches?.length || 0),
      0
    );
    const avgDurationMs =
      total > 0
        ? Math.round(items.reduce((acc, e) => acc + (e.durationMs || 0), 0) / total)
        : 0;

    const bySeverity: Record<ExecutionSeverity, number> = {
      info: 0,
      warning: 0,
      recoverable_error: 0,
      critical_error: 0,
      blocking_error: 0,
    };
    for (const item of items) {
      const sev = item.severity || 'info';
      bySeverity[sev] = (bySeverity[sev] || 0) + 1;
    }

    return {
      total,
      good,
      bad,
      active,
      success,
      recovered,
      completedWithWarnings,
      failed,
      blocked,
      cancelled,
      totalRetries,
      totalProviderSwitches,
      avgDurationMs,
      bySeverity,
      distinct: {
        agents: Array.from(new Set(items.map((e) => e.agentName).filter(Boolean))).sort(),
        providers: Array.from(new Set(items.map((e) => e.providerName).filter(Boolean))).sort(),
        models: Array.from(new Set(items.map((e) => e.modelId).filter(Boolean))).sort(),
        projects: Array.from(
          new Set(items.map((e) => e.projectPath || '').filter(Boolean))
        ).sort(),
        severities: Array.from(
          new Set(items.map((e) => e.severity || 'info'))
        ) as ExecutionSeverity[],
      },
    };
  }
}
