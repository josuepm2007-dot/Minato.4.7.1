import type { ErrorIntelligenceVault } from '../errorIntelligenceVault.ts';
import { sanitizeVaultText } from '../errorIntelligenceVault.ts';
import type { TaskMemoryStore } from './taskMemory.ts';

export type ErrorRecoverabilityClass =
  | 'transient_network'
  | 'timeout'
  | 'permission_required'
  | 'missing_dependency'
  | 'unsupported_env'
  | 'validation_error'
  | 'fatal';

export interface RecoveryDiagnosis {
  errorClass: ErrorRecoverabilityClass;
  recoverable: boolean;
  recommendedAction: string;
  shouldRetry: boolean;
  repeatedLoopDetected: boolean;
  occurrenceCount: number;
  compensationHint: string;
  suggestedBackoffMs: number;
  knownSolutions: Array<{ source: 'task_memory' | 'error_vault'; summary: string; verified: boolean }>;
  vaultRecordId?: string;
}

export class ErrorRecoveryEngine {
  private readonly errorVault?: ErrorIntelligenceVault;
  private readonly taskMemory: TaskMemoryStore;
  private recentSignatures = new Map<string, { count: number; lastSeenMs: number }>();

  constructor(options: { errorVault?: ErrorIntelligenceVault; taskMemory: TaskMemoryStore }) {
    this.errorVault = options.errorVault;
    this.taskMemory = options.taskMemory;
  }

  resetSignature(ownerUid: string, engine: string, toolName?: string): void {
    const prefix = `${ownerUid}:${engine}:${toolName || ''}:`;
    for (const key of Array.from(this.recentSignatures.keys())) {
      if (key.startsWith(prefix)) this.recentSignatures.delete(key);
    }
  }

  classifyError(rawError: string): ErrorRecoverabilityClass {
    const lower = rawError.toLowerCase();
    if (/aprobaci|approval|permiso|permission|403|unauthorized/.test(lower)) return 'permission_required';
    if (/timeout|aborted|timed out|etimedout/.test(lower)) return 'timeout';
    if (/econnreset|eai_again|502|503|504|429|network|fetch failed/.test(lower)) return 'transient_network';
    if (/no disponible en este entorno|headless|wayland|display|not found.*binary|enoent/.test(lower)) {
      return 'unsupported_env';
    }
    if (/cannot find module|missing package|dependencia/.test(lower)) return 'missing_dependency';
    if (/inválid|invalid|schema|zod|validation/.test(lower)) return 'validation_error';
    return 'fatal';
  }

  diagnoseAndRecord(input: {
    ownerUid: string;
    engine: string;
    agentName: string;
    toolName?: string;
    error: unknown;
    attempt?: number;
    maxRetries?: number;
    isIdempotent?: boolean;
    compensationHint?: string;
  }): RecoveryDiagnosis {
    const cleanMsg = sanitizeVaultText(
      input.error instanceof Error ? input.error.message : String(input.error)
    );
    const errorClass = this.classifyError(cleanMsg);
    const attempt = input.attempt ?? 0;
    const maxRetries = Math.max(0, Math.min(3, input.maxRetries ?? 1));

    // Loop detection: stop auto-retrying if the exact same signature repeats >= 3 times inside 10 min
    const sigKey = `${input.ownerUid}:${input.engine}:${input.toolName || ''}:${cleanMsg.slice(0, 80).toLowerCase()}`;
    const nowMs = Date.now();
    const prevSig = this.recentSignatures.get(sigKey);
    const withinWindow = prevSig && nowMs - prevSig.lastSeenMs < 10 * 60_000;
    const occurrenceCount = withinWindow ? prevSig.count + 1 : 1;
    this.recentSignatures.set(sigKey, { count: occurrenceCount, lastSeenMs: nowMs });
    if (this.recentSignatures.size > 400) {
      const oldest = this.recentSignatures.keys().next().value;
      if (oldest) this.recentSignatures.delete(oldest);
    }
    const repeatedLoopDetected = occurrenceCount >= 3;
    const idempotentAllowed = input.isIdempotent !== false;

    const recoverable =
      (errorClass === 'transient_network' || errorClass === 'timeout') &&
      !repeatedLoopDetected;
    const shouldRetry = recoverable && idempotentAllowed && attempt < maxRetries;
    const suggestedBackoffMs = shouldRetry ? Math.min(4000, 400 * Math.pow(2, attempt)) : 0;

    const knownSolutions: RecoveryDiagnosis['knownSolutions'] = [];
    const memoryHits = this.taskMemory.list(input.ownerUid, {
      kind: 'error_solution',
      query: cleanMsg.slice(0, 60),
    });
    for (const hit of memoryHits.slice(0, 3)) {
      knownSolutions.push({
        source: 'task_memory',
        summary: hit.summary,
        verified: hit.verified,
      });
    }

    if (this.errorVault) {
      const vaultHits = this.errorVault.listPaged({
        ownerUid: input.ownerUid,
        search: cleanMsg.split(/\s+/).slice(0, 3).join(' '),
        pageSize: 3,
      });
      for (const vh of vaultHits.entries) {
        if (vh.solutionAppliedOrProposed) {
          knownSolutions.push({
            source: 'error_vault',
            summary: vh.solutionAppliedOrProposed,
            verified: vh.status === 'resolved',
          });
        }
      }
    }

    let recommendedAction = 'Registrar el error y solicitar revisión del usuario.';
    let compensationHint =
      input.compensationHint?.trim() || 'Verificar el estado actual antes de relanzar la operación.';
    if (repeatedLoopDetected) {
      recommendedAction = 'Bucle de error repetitivo detectado: detener reintentos automáticos y escalar al usuario o cambiar de estrategia.';
      compensationHint = 'Restaurar checkpoint previo si hubo modificaciones parciales.';
    } else if (!idempotentAllowed && (errorClass === 'transient_network' || errorClass === 'timeout')) {
      recommendedAction = 'Operación no idempotente: no se reintenta automáticamente para evitar efectos duplicados.';
      compensationHint = 'Comprobar si la acción ya se ejecutó externamente antes de continuar.';
    } else if (errorClass === 'transient_network') {
      recommendedAction = 'Reintentar con espera exponencial controlada.';
      compensationHint = 'Mantener idempotencyKey al reintentar.';
    } else if (errorClass === 'timeout') {
      recommendedAction = 'Reintentar una vez o reducir alcance / aumentar timeout en perfil BALANCED.';
      compensationHint = 'Comprobar procesos activos antes de relanzar.';
    } else if (errorClass === 'permission_required') {
      recommendedAction = 'Solicitar aprobación explícita antes de continuar.';
      compensationHint = 'Ninguna modificación realizada; esperar autorización.';
    } else if (errorClass === 'unsupported_env') {
      recommendedAction = 'Informar requisito real del entorno y usar alternativa compatible.';
      compensationHint = 'Conmutar a backend compatible (HTTP/DOM, AT-SPI o modo lectura).';
    } else if (errorClass === 'missing_dependency') {
      recommendedAction = 'Comprobar dependencias instaladas o usar alternativa integrada.';
      compensationHint = 'No modificar archivos del proyecto hasta resolver la dependencia.';
    } else if (errorClass === 'validation_error') {
      recommendedAction = 'Corregir parámetros de entrada según el esquema esperado.';
      compensationHint = 'Ajustar entrada antes de volver a invocar la herramienta.';
    }

    if (input.compensationHint?.trim()) {
      compensationHint = input.compensationHint.trim();
    }

    let vaultRecordId: string | undefined;
    if (this.errorVault) {
      const rec = this.errorVault.recordError({
        ownerUid: input.ownerUid,
        project: 'autonomous-control',
        agent: input.agentName,
        errorType: `autonomous_${errorClass}`,
        severity: repeatedLoopDetected ? 'critical' : recoverable ? 'warning' : 'error',
        affectedFileOrComponent: input.toolName || input.engine,
        technicalMessage: cleanMsg,
        probableCause: recommendedAction,
        diagnosis: `Clasificado como ${errorClass} (intento ${attempt + 1}/${maxRetries + 1}, repetición #${occurrenceCount}${idempotentAllowed ? '' : ', no-idempotente'}).`,
        solutionAppliedOrProposed: knownSolutions[0]?.summary || recommendedAction,
        retryCount: attempt,
        status: shouldRetry ? 'repairing' : 'pending',
      });
      vaultRecordId = rec?.id;
    }

    return {
      errorClass,
      recoverable,
      recommendedAction,
      shouldRetry,
      repeatedLoopDetected,
      occurrenceCount,
      compensationHint,
      suggestedBackoffMs,
      knownSolutions,
      vaultRecordId,
    };
  }

  recordVerifiedFix(input: {
    ownerUid: string;
    engine: string;
    errorSignature: string;
    solution: string;
    toolName?: string;
    vaultRecordId?: string;
  }): void {
    this.taskMemory.recordErrorSolution({
      ownerUid: input.ownerUid,
      errorSignature: input.errorSignature,
      solution: input.solution,
      engine: input.engine,
      toolName: input.toolName,
      verified: true,
    });
    if (this.errorVault && input.vaultRecordId) {
      this.errorVault.update(input.vaultRecordId, input.ownerUid, {
        status: 'resolved',
        solutionAppliedOrProposed: input.solution,
      });
    }
  }
}
