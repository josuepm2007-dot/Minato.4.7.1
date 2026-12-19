import crypto from 'node:crypto';
import type { AgentRole, AgentToolId } from '../../types.ts';
import type { VersionedPersistenceManager } from '../persistence.ts';
import type {
  EngineeringSkill,
  SkillCategory,
  SkillStatus,
  SkillTestResult,
} from '../types.ts';

const STORE_NAME = 'skills';

export const ALL_SKILL_CATEGORIES: SkillCategory[] = [
  'languages',
  'frameworks',
  'backend',
  'frontend',
  'apis',
  'databases',
  'migrations',
  'architecture',
  'testing',
  'tdd',
  'security',
  'appsec',
  'debugging',
  'refactoring',
  'performance',
  'documentation',
  'devops',
  'containers',
  'git_workflows',
  'code_review',
  'model_routing',
  'context_management',
  'continuous_learning',
  'evaluation',
];

function seedEngineeringSkills(): EngineeringSkill[] {
  const now = new Date().toISOString();
  const base: Array<
    Omit<EngineeringSkill, 'usageCount' | 'successRate' | 'createdAt' | 'updatedAt' | 'status'>
  > = [
    {
      id: 'skill-ts-strict-engineering',
      name: 'TypeScript Strict & Modular Contracts',
      category: 'languages',
      version: '1.0.0',
      description: 'Tipos estrictos sin any injustificado, contratos explícitos y compilación limpia con tsc.',
      instructions:
        'Usa interfaces explícitas, uniones discriminadas, manejo exhaustivo de errores (unknown en catch) y evita @ts-ignore o as any.',
      triggers: ['typescript', 'tsconfig', 'type', 'interface', 'compilacion', 'tsc'],
      dependencies: [],
      recommendedTools: ['workspace_read', 'code_diagnostics', 'diff_propose'],
      languages: ['TypeScript', 'JavaScript'],
      restrictions: ['No usar any para suprimir errores reales de contrato'],
      examples: ['catch (err: unknown) { const msg = err instanceof Error ? err.message : String(err); }'],
    },
    {
      id: 'skill-react-tailwind-ui',
      name: 'React + Tailwind Clean Architecture',
      category: 'frontend',
      version: '1.0.0',
      description: 'Componentes modulares en React 19 con Tailwind v4 y estados reales de carga/vacío/error.',
      instructions:
        'Mantén la jerarquía visual, separa lógica en helpers/hooks, maneja estados vacíos honestos sin datos simulados y usa apiFetch para peticiones autenticadas.',
      triggers: ['react', 'tailwind', 'componente', 'ui', 'modal', 'frontend', 'tab'],
      dependencies: ['skill-ts-strict-engineering'],
      recommendedTools: ['workspace_read', 'diff_propose'],
      languages: ['TypeScript', 'HTML', 'CSS'],
      restrictions: ['Prohibido fabricar métricas falsas o placeholders en producción'],
      examples: ['Mostrar "No ejecutado" o "0" cuando no existan ejecuciones registradas.'],
    },
    {
      id: 'skill-express-api-hardening',
      name: 'Express API Validation & Auth Guardrails',
      category: 'backend',
      version: '1.0.0',
      description: 'Validación Zod en endpoints, autorización por sesión/CSRF y respuestas seguras sin secretos.',
      instructions:
        'Valida todo payload con parseWithSchema, exige requireApiSession y verifyApprovalToken en mutaciones sensibles, y aplica redactSecrets antes de responder errores.',
      triggers: ['express', 'api', 'route', 'endpoint', 'middleware', 'zod', 'backend'],
      dependencies: ['skill-ts-strict-engineering'],
      recommendedTools: ['workspace_read', 'diff_propose', 'code_diagnostics'],
      languages: ['TypeScript'],
      restrictions: ['Nunca devolver stack traces crudos o API keys en errores HTTP'],
      examples: ['const payload = parseWithSchema(schema, req.body || {});'],
    },
    {
      id: 'skill-sql-safe-migrations',
      name: 'Database Schema & Reversible Migrations',
      category: 'migrations',
      version: '1.0.0',
      description: 'Diseño relacional seguro con backups previos, verificación de checksum y plan de rollback.',
      instructions:
        'Antes de aplicar migraciones crea respaldo automático, valida integridad estructural y prohíbe DROP/TRUNCATE sin aprobación explícita.',
      triggers: ['sql', 'schema', 'migration', 'postgres', 'sqlite', 'database', 'drizzle'],
      dependencies: [],
      recommendedTools: ['workspace_read', 'code_diagnostics'],
      languages: ['SQL', 'TypeScript'],
      restrictions: ['Requiere aprobación explícita vinculada al archivo/migración'],
      examples: ['Backup automático previo + migración idempotente + verificación posterior.'],
    },
    {
      id: 'skill-tdd-red-green-refactor',
      name: 'TDD Red-Green-Refactor Discipline',
      category: 'tdd',
      version: '1.0.0',
      description: 'Define caso de prueba reproducible primero, implementa cambio mínimo y refactoriza verificando.',
      instructions:
        '1) Redacta prueba que reproduzca el fallo o requisito; 2) Verifica que falla por el motivo esperado; 3) Implementa lo mínimo para pasar; 4) Refactoriza manteniendo verde.',
      triggers: ['tdd', 'test', 'vitest', 'prueba', 'regresion', 'unit', 'spec'],
      dependencies: [],
      recommendedTools: ['workspace_read', 'diff_propose', 'code_diagnostics'],
      languages: ['TypeScript', 'Python', 'JavaScript'],
      restrictions: ['Nunca marcar pruebas como aprobadas sin haberlas ejecutado realmente'],
      examples: ['tests/*.test.ts con tempdir aislado en os.tmpdir()'],
    },
    {
      id: 'skill-appsec-owasp-audit',
      name: 'AppSec & OWASP Verification',
      category: 'appsec',
      version: '1.0.0',
      description: 'Detección de XSS, SSRF, path traversal, shell injection y secretos expuestos.',
      instructions:
        'Usa execFile con lista blanca de argumentos (nunca shell interpolation), confina rutas con workspace.safePath y revisa reglas CORS/CSP.',
      triggers: ['seguridad', 'security', 'xss', 'ssrf', 'traversal', 'secret', 'owasp', 'audit'],
      dependencies: [],
      recommendedTools: ['workspace_read', 'code_diagnostics'],
      languages: ['TypeScript', 'JavaScript', 'Python', 'SQL'],
      restrictions: ['No modificar configuraciones de seguridad automáticamente sin aprobación'],
      examples: ['execFile("git", ["status"], { cwd }) en lugar de exec("git ...")'],
    },
    {
      id: 'skill-build-fix-surgical',
      name: 'Surgical Build & Typecheck Recovery',
      category: 'debugging',
      version: '1.0.0',
      description: 'Corrección mínima de errores tsc, imports rotos y fallos de bundler Vite.',
      instructions:
        'Lee el error exacto del compilador, inspecciona definiciones reales antes de editar y valida re-ejecutando typecheck/build.',
      triggers: ['build', 'error', 'compile', 'vite', 'broken', 'import', 'fix'],
      dependencies: ['skill-ts-strict-engineering'],
      recommendedTools: ['workspace_read', 'code_diagnostics', 'diff_propose'],
      languages: ['TypeScript', 'JavaScript'],
      restrictions: ['Prohibido ocultar errores desactivando checks o eliminando tests'],
      examples: ['Corregir firma incompatible alineando la interfaz compartida.'],
    },
    {
      id: 'skill-code-review-evidence',
      name: 'Evidence-Backed Code Review',
      category: 'code_review',
      version: '1.0.0',
      description: 'Revisión crítica estructurada por severidad, evidencia de archivo/línea y casos límite.',
      instructions:
        'Cita archivo y línea exacta, distingue riesgo real vs estilo, señala pruebas faltantes y valida separación de permisos.',
      triggers: ['review', 'revision', 'pr', 'diff', 'calidad', 'refactor'],
      dependencies: [],
      recommendedTools: ['workspace_read', 'code_diagnostics'],
      languages: ['TypeScript', 'Python', 'JavaScript'],
      restrictions: ['El revisor no auto-aprueba sus propios cambios'],
      examples: ['[HIGH] server/routes/x.ts:42 — Falta validar aprobación antes de escribir.'],
    },
    {
      id: 'skill-architecture-modular',
      name: 'Modular System Architecture & Boundaries',
      category: 'architecture',
      version: '1.0.0',
      description: 'Separación clara entre transporte HTTP, lógica de dominio, persistencia y UI.',
      instructions:
        'Evita duplicar orquestadores o tiendas existentes; extiende módulos con interfaces limpias y flujos unidireccionales.',
      triggers: ['arquitectura', 'architecture', 'diseño', 'modular', 'plan', 'contrato'],
      dependencies: [],
      recommendedTools: ['workspace_read', 'doc_search'],
      languages: ['TypeScript', 'Python'],
      restrictions: ['No crear abstracciones especulativas sin uso real'],
      examples: ['Rutas en server/routes/* delegan lógica a server/engineering/*'],
    },
    {
      id: 'skill-context-budget-compaction',
      name: 'Selective Context & Evidence Compaction',
      category: 'context_management',
      version: '1.0.0',
      description: 'Carga selectiva por grafo de dependencias preservando errores, archivos y evidencia.',
      instructions:
        'Prioriza archivos directamente referenciados y vecinos de importación; compacta prosa larga sin perder rutas de archivo ni trazas.',
      triggers: ['contexto', 'context', 'tokens', 'compactar', 'grafo', 'dependencias'],
      dependencies: [],
      recommendedTools: ['workspace_read', 'memory_rw'],
      languages: ['TypeScript'],
      restrictions: ['Nunca descartar evidencia verificada ni resultados de prueba en compactación'],
      examples: ['Incluir top-K archivos por relevancia + edges del codeGraph.'],
    },
    {
      id: 'skill-continuous-learning-gate',
      name: 'Continuous Learning Candidate Verification',
      category: 'continuous_learning',
      version: '1.0.0',
      description: 'Extrae patrones verificables como Candidate, deduplica y promueve solo tras evaluación.',
      instructions:
        'Registra trigger, contexto, acción recomendada y evidencia real. Nunca promuevas aprendizajes sin evaluación y aprobación.',
      triggers: ['learning', 'aprendizaje', 'patron', 'leccion', 'memoria'],
      dependencies: [],
      recommendedTools: ['memory_rw', 'doc_search'],
      languages: ['TypeScript'],
      restrictions: ['Prohibida promoción automática sin estado Approved'],
      examples: ['Candidate -> Evaluating -> Approved -> Promoted Memory'],
    },
    {
      id: 'skill-git-worktree-isolation',
      name: 'Git Worktree Safe Isolation',
      category: 'git_workflows',
      version: '1.0.0',
      description: 'Aislamiento por worktree real cuando existe repositorio Git; reporte honesto si no existe .git.',
      instructions:
        'Comprueba git rev-parse primero. Solo crea worktrees reales si existe repo Git válido; nunca ejecutes git reset --hard destructivo.',
      triggers: ['git', 'worktree', 'branch', 'rama', 'merge', 'aislamiento'],
      dependencies: [],
      recommendedTools: ['workspace_read', 'code_diagnostics'],
      languages: ['Bash', 'TypeScript'],
      restrictions: ['Prohibido simular worktrees cuando el directorio no es un repositorio Git'],
      examples: ['git worktree add .minato-worktrees/task-1 -b minato/task-1'],
    },
    {
      id: 'skill-threejs-webgl-3d',
      name: 'Three.js WebGL Procedural 3D & Interaction',
      category: 'frontend',
      version: '1.0.0',
      description: 'Escenas 3D interactivas con Three.js puro en React useRef, texturas Canvas2D/GLSL, OrbitControls y limpieza GPU.',
      instructions:
        'Monta WebGLRenderer dentro de useRef con ResizeObserver, SRGBColorSpace + ACESFilmicToneMapping, OrbitControls desde three/addons/controls/OrbitControls.js, texturas procedurales cuando no hay bitmaps externos, cancelAnimationFrame + dispose() al desmontar y listener webglcontextlost.',
      triggers: ['three', 'threejs', 'webgl', '3d', 'solar', 'planeta', 'shader', 'orbita', 'canvas'],
      dependencies: ['skill-react-tailwind-ui'],
      recommendedTools: ['workspace_read', 'diff_propose', 'code_diagnostics'],
      languages: ['TypeScript', 'GLSL'],
      restrictions: ['Nunca simular escenas 3D con maquetas estáticas ni olvidar dispose() y cancelAnimationFrame'],
      examples: ['import { OrbitControls } from "three/addons/controls/OrbitControls.js";'],
    },
    {
      id: 'skill-incremental-anti-truncation',
      name: 'Incremental Large-Project Anti-Truncation',
      category: 'architecture',
      version: '1.0.0',
      description: 'Construcción modular incremental para proyectos extensos sin truncamientos, stubs ni archivos incompletos.',
      instructions:
        'Divide proyectos grandes en módulos independientes con contratos explícitos; entrega cada archivo completo sin "..." ni placeholders y verifica cierres de llaves/tags y exportaciones cruzadas.',
      triggers: ['grande', 'extenso', 'modulo', 'arquitectura', 'completo', 'truncamiento', 'simulador'],
      dependencies: ['skill-architecture-modular'],
      recommendedTools: ['workspace_read', 'diff_propose', 'code_diagnostics'],
      languages: ['TypeScript', 'HTML', 'CSS'],
      restrictions: ['Prohibido emitir "// ... resto del código" o truncar bloques minato-actions'],
      examples: ['Dividir en DataEngine, SceneRenderer, CameraController, Explorer, Comparison, Timeline y HUD.'],
    },
  ];

  return base.map((item) => ({
    ...item,
    status: 'active' as SkillStatus,
    usageCount: 0,
    successRate: 1,
    createdAt: now,
    updatedAt: now,
  }));
}

export class SkillRegistry {
  private readonly persistence?: VersionedPersistenceManager;
  private skills: EngineeringSkill[];

  constructor(persistence?: VersionedPersistenceManager) {
    this.persistence = persistence;
    const seeded = seedEngineeringSkills();
    if (this.persistence) {
      const loaded = this.persistence.loadStore<EngineeringSkill[]>(STORE_NAME, seeded, {
        validate: (d): d is EngineeringSkill[] => Array.isArray(d),
      });
      this.skills = loaded.data.length > 0 ? loaded.data : seeded;
      // Ensure any new baseline skills added in code are available if missing
      const existingIds = new Set(this.skills.map((s) => s.id));
      let added = false;
      for (const s of seeded) {
        if (!existingIds.has(s.id)) {
          this.skills.push(s);
          added = true;
        }
      }
      if (added) this.persist();
    } else {
      this.skills = seeded;
    }
  }

  private persist(): void {
    if (!this.persistence) return;
    this.persistence.saveStore(STORE_NAME, this.skills);
  }

  list(filter?: { category?: SkillCategory; status?: SkillStatus }): EngineeringSkill[] {
    return this.skills
      .filter((s) => {
        if (filter?.category && s.category !== filter.category) return false;
        if (filter?.status && s.status !== filter.status) return false;
        return true;
      })
      .map((s) => ({ ...s }));
  }

  get(id: string): EngineeringSkill | undefined {
    const found = this.skills.find((s) => s.id === id);
    return found ? { ...found } : undefined;
  }

  upsert(
    input: Omit<
      EngineeringSkill,
      'id' | 'usageCount' | 'successRate' | 'createdAt' | 'updatedAt'
    > & { id?: string }
  ): EngineeringSkill {
    const now = new Date().toISOString();
    const idx = input.id ? this.skills.findIndex((s) => s.id === input.id) : -1;
    if (idx >= 0) {
      const prev = this.skills[idx];
      const updated: EngineeringSkill = {
        ...prev,
        ...input,
        id: prev.id,
        updatedAt: now,
      };
      this.skills[idx] = updated;
      this.persist();
      return { ...updated };
    }
    const created: EngineeringSkill = {
      ...input,
      id: input.id?.trim() || `skill-${crypto.randomUUID().slice(0, 8)}`,
      usageCount: 0,
      successRate: 1,
      createdAt: now,
      updatedAt: now,
    };
    this.skills.push(created);
    this.persist();
    return { ...created };
  }

  setStatus(id: string, status: SkillStatus): EngineeringSkill | null {
    const idx = this.skills.findIndex((s) => s.id === id);
    if (idx < 0) return null;
    this.skills[idx] = {
      ...this.skills[idx],
      status,
      updatedAt: new Date().toISOString(),
    };
    this.persist();
    return { ...this.skills[idx] };
  }

  runSelfTest(id: string): SkillTestResult | null {
    const idx = this.skills.findIndex((s) => s.id === id);
    if (idx < 0) return null;
    const skill = this.skills[idx];
    const errors: string[] = [];
    if (!skill.name.trim()) errors.push('Nombre vacío.');
    if (!skill.instructions.trim() || skill.instructions.trim().length < 20) {
      errors.push('Instrucciones insuficientes (< 20 caracteres).');
    }
    if (!/^\d+\.\d+\.\d+$/.test(skill.version)) {
      errors.push(`Versión semver inválida: "${skill.version}".`);
    }
    if (!Array.isArray(skill.triggers) || skill.triggers.length === 0) {
      errors.push('Debe definir al menos 1 trigger para carga selectiva.');
    }
    for (const depId of skill.dependencies) {
      const dep = this.skills.find((s) => s.id === depId);
      if (!dep) {
        errors.push(`Dependencia faltante: "${depId}".`);
      } else if (dep.status === 'deprecated') {
        errors.push(`Dependencia deprecada: "${depId}".`);
      }
    }

    const result: SkillTestResult = {
      passed: errors.length === 0,
      checkedAt: new Date().toISOString(),
      details:
        errors.length === 0
          ? `Validación estructural y de dependencias aprobada (${skill.triggers.length} triggers, v${skill.version}).`
          : `Fallos detectados: ${errors.join(' ')}`,
    };
    this.skills[idx] = {
      ...skill,
      lastTestResult: result,
      updatedAt: new Date().toISOString(),
    };
    this.persist();
    return result;
  }

  recordUsage(id: string, ok: boolean): void {
    const idx = this.skills.findIndex((s) => s.id === id);
    if (idx < 0) return;
    const s = this.skills[idx];
    const nextCount = s.usageCount + 1;
    const prevSuccesses = s.successRate * s.usageCount;
    const nextRate = Number(
      ((prevSuccesses + (ok ? 1 : 0)) / nextCount).toFixed(3)
    );
    this.skills[idx] = {
      ...s,
      usageCount: nextCount,
      successRate: nextRate,
      updatedAt: new Date().toISOString(),
    };
    this.persist();
  }

  /**
   * Selective skill loading with explicit rationale, deduplication, and tool-compatibility check.
   */
  selectSkillsWithRationale(options: {
    instruction: string;
    detectedLanguages?: string[];
    role?: AgentRole;
    allowedTools?: AgentToolId[];
    excludeSkillIds?: string[];
    maxSkills?: number;
  }): Array<{
    skill: EngineeringSkill;
    score: number;
    matchedTriggers: string[];
    reasons: string[];
    missingTools: AgentToolId[];
  }> {
    const normalize = (val: string) =>
      String(val || '')
        .toLowerCase()
        .normalize('NFD')
        .replace(/[\u0300-\u036f]/g, '');
    const text = normalize(options.instruction || '');
    const langs = new Set((options.detectedLanguages || []).map((l) => l.toLowerCase()));
    const excluded = new Set(options.excludeSkillIds || []);
    const allowedToolSet = options.allowedTools ? new Set(options.allowedTools) : null;
    const activeCatalogCount = Math.max(1, this.skills.filter((s) => s.status === 'active').length);
    const maxSkills =
      options.maxSkills !== undefined
        ? Math.max(1, Math.min(activeCatalogCount, options.maxSkills))
        : activeCatalogCount;

    const roleCategoryAffinities: Record<string, SkillCategory[]> = {
      architect: ['architecture', 'databases', 'migrations', 'context_management'],
      developer: ['languages', 'frontend', 'backend', 'apis', 'debugging', 'refactoring', 'tdd'],
      designer: ['frontend', 'documentation'],
      analyst: ['architecture', 'evaluation', 'performance', 'context_management'],
      auditor: ['security', 'appsec', 'code_review', 'testing', 'tdd'],
      documenter: ['documentation', 'architecture'],
      researcher: ['continuous_learning', 'context_management', 'documentation'],
    };
    const affinities = new Set(
      options.role ? roleCategoryAffinities[options.role] || [] : []
    );

    const seenIds = new Set<string>();
    const results = this.skills
      .filter((s) => {
        if (s.status !== 'active') return false;
        if (excluded.has(s.id) || seenIds.has(s.id)) return false;
        if (options.role && s.compatibleRoles && s.compatibleRoles.length > 0 && !s.compatibleRoles.includes(options.role)) {
          return false;
        }
        seenIds.add(s.id);
        return true;
      })
      .map((s) => {
        let score = 0;
        const matchedTriggers: string[] = [];
        const reasons: string[] = [];
        for (const trig of s.triggers) {
          if (trig && text.includes(normalize(trig))) {
            score += 3;
            matchedTriggers.push(trig);
          }
        }
        if (matchedTriggers.length > 0) {
          reasons.push(`triggers: ${matchedTriggers.slice(0, 3).join(', ')}`);
        }
        const matchedLangs: string[] = [];
        for (const lang of s.languages) {
          if (langs.has(lang.toLowerCase())) {
            score += 2;
            matchedLangs.push(lang);
          }
        }
        if (matchedLangs.length > 0) {
          reasons.push(`lenguajes: ${matchedLangs.join(', ')}`);
        }
        if (affinities.has(s.category)) {
          score += 2;
          reasons.push(`afinidad con rol ${options.role}`);
        }
        const missingTools = allowedToolSet
          ? s.recommendedTools.filter((t) => !allowedToolSet.has(t))
          : [];
        if (missingTools.length > 0 && missingTools.length === s.recommendedTools.length) {
          score -= 1;
        }
        return {
          skill: {
            ...s,
            purpose: s.purpose || s.description,
            activationCondition:
              s.activationCondition || `Se activa con: ${s.triggers.slice(0, 5).join(', ')}`,
            expectedInputs: s.expectedInputs || ['Instrucción del usuario', 'Archivos/contexto relevante'],
            expectedOutputs: s.expectedOutputs || ['Aplicación verificable de la guía o diagnóstico'],
          },
          score,
          matchedTriggers,
          reasons,
          missingTools,
        };
      })
      .filter((entry) => entry.score >= 2)
      .sort((a, b) => b.score - a.score || b.skill.successRate - a.skill.successRate)
      .slice(0, maxSkills);

    return results;
  }

  /**
   * Selective skill loading: only active skills matching instruction, detected languages, or agent role.
   */
  selectSkillsForTask(options: {
    instruction: string;
    detectedLanguages?: string[];
    role?: AgentRole;
    maxSkills?: number;
  }): EngineeringSkill[] {
    return this.selectSkillsWithRationale(options).map((entry) => entry.skill);
  }

  exportJson(): { exportedAt: string; count: number; skills: EngineeringSkill[] } {
    return {
      exportedAt: new Date().toISOString(),
      count: this.skills.length,
      skills: this.list(),
    };
  }

  importJson(rawSkills: Array<Partial<EngineeringSkill>>): {
    imported: number;
    skipped: number;
  } {
    let imported = 0;
    let skipped = 0;
    for (const item of rawSkills) {
      if (
        !item ||
        typeof item.name !== 'string' ||
        !item.name.trim() ||
        typeof item.instructions !== 'string' ||
        !item.instructions.trim()
      ) {
        skipped += 1;
        continue;
      }
      const category: SkillCategory = ALL_SKILL_CATEGORIES.includes(
        item.category as SkillCategory
      )
        ? (item.category as SkillCategory)
        : 'languages';

      this.upsert({
        id: typeof item.id === 'string' && item.id.trim() ? item.id.trim() : undefined,
        name: item.name.trim(),
        category,
        version: typeof item.version === 'string' && /^\d+\.\d+\.\d+$/.test(item.version) ? item.version : '1.0.0',
        description: typeof item.description === 'string' ? item.description : item.name.trim(),
        instructions: item.instructions.trim(),
        triggers: Array.isArray(item.triggers)
          ? item.triggers.map((t) => String(t).trim()).filter(Boolean)
          : ['general'],
        dependencies: Array.isArray(item.dependencies)
          ? item.dependencies.map((d) => String(d).trim()).filter(Boolean)
          : [],
        recommendedTools: Array.isArray(item.recommendedTools)
          ? (item.recommendedTools as AgentToolId[])
          : ['workspace_read'],
        languages: Array.isArray(item.languages)
          ? item.languages.map((l) => String(l).trim()).filter(Boolean)
          : ['TypeScript'],
        restrictions: Array.isArray(item.restrictions)
          ? item.restrictions.map((r) => String(r).trim()).filter(Boolean)
          : [],
        examples: Array.isArray(item.examples)
          ? item.examples.map((e) => String(e).trim()).filter(Boolean)
          : [],
        status:
          item.status === 'active' || item.status === 'inactive' || item.status === 'deprecated'
            ? item.status
            : 'active',
      });
      imported += 1;
    }
    return { imported, skipped };
  }
}
