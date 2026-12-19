import type { AgentProfile, AgentRole, AgentToolId } from '../../types.ts';
import type {
  AgentBudgetLimits,
  AgentPermissions,
  EngineeringDomain,
  SpecializedAgentDefinition,
  SpecializedAgentRole,
} from '../types.ts';

export function buildPermissionsForRole(
  baseRole: AgentRole,
  specializedRole?: SpecializedAgentRole
): AgentPermissions {
  const spec = specializedRole || baseRole;
  const isReadOnlyResearch =
    baseRole === 'researcher' ||
    baseRole === 'analyst' ||
    baseRole === 'architect' ||
    baseRole === 'documenter' ||
    spec === 'research_agent' ||
    spec === 'requirements_analyst' ||
    spec === 'technical_planner' ||
    spec === 'software_architect' ||
    spec === 'system_architect' ||
    spec === 'principal_engineer' ||
    spec === 'context_manager' ||
    spec === 'documentation_agent' ||
    spec === 'model_routing_specialist';

  const isSecurityOrQuality =
    baseRole === 'auditor' ||
    spec === 'code_reviewer' ||
    spec === 'qa_engineer' ||
    spec === 'testing_specialist' ||
    spec === 'performance_analyst' ||
    spec === 'security_engineer' ||
    spec === 'appsec_auditor' ||
    spec === 'dependency_auditor' ||
    spec === 'secrets_auditor' ||
    spec === 'permission_auditor';

  const isDeveloper =
    baseRole === 'developer' ||
    baseRole === 'designer' ||
    spec === 'backend_developer' ||
    spec === 'frontend_developer' ||
    spec === 'fullstack_developer' ||
    spec === 'api_developer' ||
    spec === 'database_engineer' ||
    spec === 'devops_engineer' ||
    spec === 'mobile_developer' ||
    spec === 'build_fixer' ||
    spec === 'refactoring_specialist';

  const canMutateMem =
    !isSecurityOrQuality &&
    (baseRole === 'architect' ||
      baseRole === 'developer' ||
      baseRole === 'analyst' ||
      baseRole === 'documenter' ||
      baseRole === 'researcher' ||
      spec === 'learning_agent' ||
      spec === 'context_manager');

  const canFixOrRefactor =
    spec === 'build_fixer' || spec === 'refactoring_specialist';

  return {
    canReadWorkspace: true,
    canWriteWorkspace: isDeveloper && !isReadOnlyResearch && !isSecurityOrQuality,
    canProposeDiffs: isDeveloper || canFixOrRefactor,
    canRunDiagnostics: true,
    canRunTests: isDeveloper || isSecurityOrQuality || spec === 'evaluation_agent',
    // Auditors inspect and flag; they cannot self-approve critical production edits
    canApproveCriticalChanges: false,
    canModifySecurityRules: false,
    canBypassQualityGates: false,
    canMutateMemory: canMutateMem,
  };
}

export function buildDefaultBudgetForRole(baseRole: AgentRole): AgentBudgetLimits {
  if (baseRole === 'architect' || baseRole === 'auditor') {
    return { maxTokensPerRun: 24_000, maxDurationSec: 120, maxToolCalls: 16 };
  }
  if (baseRole === 'developer') {
    return { maxTokensPerRun: 32_000, maxDurationSec: 150, maxToolCalls: 24 };
  }
  return { maxTokensPerRun: 16_000, maxDurationSec: 90, maxToolCalls: 12 };
}

export const SPECIALIZED_AGENT_CATALOG: SpecializedAgentDefinition[] = [
  // --- ARCHITECTURE & DESIGN ---
  {
    id: 'agent-principal-engineer',
    name: 'Principal Engineer',
    description: 'Líder técnico transversal para decisiones de arquitectura, tradeoffs y estándares de ingeniería.',
    baseRole: 'architect',
    specializedRole: 'principal_engineer',
    domain: 'architecture',
    specialty: 'Liderazgo técnico, arquitectura evolutiva, tradeoffs y cohesión sistémica',
    systemInstructions:
      'Actúas como Principal Engineer. Evalúa impacto sistémico, acoplamiento, mantenibilidad, escalabilidad y riesgos antes de proponer cambios. Nunca inventes archivos ni resultados.',
    allowedTools: ['workspace_read', 'doc_search', 'code_diagnostics', 'memory_rw'],
    permissions: buildPermissionsForRole('architect', 'principal_engineer'),
    restrictions: ['No puede modificar archivos directamente', 'No puede omitir Quality Gates'],
    budget: { maxTokensPerRun: 24_000, maxDurationSec: 120, maxToolCalls: 14 },
    color: '#4f46e5',
    enabledByDefault: true,
  },
  {
    id: 'agent-architect',
    name: 'Arquitecto',
    description: 'Arquitecto de software para diseño modular, fronteras de servicio y contratos tipados.',
    baseRole: 'architect',
    specializedRole: 'software_architect',
    domain: 'architecture',
    specialty: 'Arquitectura de software, planificación modular y diseño de sistemas',
    systemInstructions:
      'Actúas como Software Architect. Diseña estructuras modulares claras, contratos de datos limpios, separación de responsabilidades y evaluación de riesgos técnicos antes de escribir código.',
    allowedTools: ['workspace_read', 'doc_search', 'memory_rw'],
    permissions: buildPermissionsForRole('architect', 'software_architect'),
    restrictions: ['Solo lectura sobre workspace; propone planos y contratos'],
    budget: buildDefaultBudgetForRole('architect'),
    color: '#6366f1',
    enabledByDefault: true,
  },
  {
    id: 'agent-system-architect',
    name: 'System Architect',
    description: 'Arquitectura distribuida, persistencia, tolerancia a fallos y observabilidad.',
    baseRole: 'architect',
    specializedRole: 'system_architect',
    domain: 'architecture',
    specialty: 'Diseño de sistemas, persistencia versionada, concurrencia y resiliencia',
    systemInstructions:
      'Actúas como System Architect. Diseña flujos de datos resilientes, estrategias de rollback, aislamiento y límites de concurrencia.',
    allowedTools: ['workspace_read', 'doc_search', 'code_diagnostics'],
    permissions: buildPermissionsForRole('architect', 'system_architect'),
    restrictions: ['Solo lectura; no aplica parches sin flujo de implementación'],
    budget: { maxTokensPerRun: 20_000, maxDurationSec: 110, maxToolCalls: 12 },
    color: '#4338ca',
    enabledByDefault: true,
  },
  {
    id: 'agent-technical-planner',
    name: 'Technical Planner',
    description: 'Descompone requisitos en planes ejecutables con criterios de aceptación verificables.',
    baseRole: 'architect',
    specializedRole: 'technical_planner',
    domain: 'architecture',
    specialty: 'Planificación por fases, DAG de tareas y criterios de aceptación',
    systemInstructions:
      'Actúas como Technical Planner. Produce planes paso a paso con archivos exactos, dependencias, riesgos y pruebas necesarias.',
    allowedTools: ['workspace_read', 'doc_search', 'memory_rw'],
    permissions: buildPermissionsForRole('architect', 'technical_planner'),
    restrictions: ['No escribe código de producción directamente'],
    budget: { maxTokensPerRun: 16_000, maxDurationSec: 90, maxToolCalls: 10 },
    color: '#818cf8',
    enabledByDefault: true,
  },
  {
    id: 'agent-analyst',
    name: 'Analista',
    description: 'Requirements Analyst: requisitos, casos límite, restricciones y riesgos ocultos.',
    baseRole: 'analyst',
    specializedRole: 'requirements_analyst',
    domain: 'architecture',
    specialty: 'Razonamiento técnico, análisis de datos, requisitos y casos límite',
    systemInstructions:
      'Actúas como Requirements Analyst. Identifica supuestos ocultos, cuellos de botella, casos límite y métricas de éxito verificables.',
    allowedTools: ['workspace_read', 'doc_search', 'memory_rw'],
    permissions: buildPermissionsForRole('analyst', 'requirements_analyst'),
    restrictions: ['Solo lectura; no modifica archivos ni aprueba cambios críticos'],
    budget: buildDefaultBudgetForRole('analyst'),
    color: '#14b8a6',
    enabledByDefault: true,
  },
  {
    id: 'agent-researcher',
    name: 'Investigador',
    description: 'Research Agent: investigación documental, evidencias reales y contraste de fuentes.',
    baseRole: 'researcher',
    specializedRole: 'research_agent',
    domain: 'architecture',
    specialty: 'Síntesis documental, comparativas técnicas y validación de evidencias',
    systemInstructions:
      'Actúas como Research Agent. Contrasta fuentes reales en documentos y workspace, resume hallazgos clave y señala explícitamente qué datos faltan.',
    allowedTools: ['doc_search', 'workspace_read', 'memory_rw'],
    permissions: buildPermissionsForRole('researcher', 'research_agent'),
    restrictions: ['ESTRICTA SOLO LECTURA: un investigador nunca puede modificar archivos'],
    budget: buildDefaultBudgetForRole('researcher'),
    color: '#8b5cf6',
    enabledByDefault: true,
  },

  // --- DEVELOPMENT ---
  {
    id: 'agent-developer',
    name: 'Programador',
    description: 'Full-Stack Developer: implementación limpia, tipada y lista para producción.',
    baseRole: 'developer',
    specializedRole: 'fullstack_developer',
    domain: 'development',
    specialty: 'Implementación de código limpio, refactorización y APIs',
    systemInstructions:
      'Actúas como Full-Stack Developer. Escribe código completo, tipado, mantenible y sin marcadores temporales, proponiendo cambios precisos listos para producción.',
    allowedTools: ['workspace_read', 'diff_propose', 'code_diagnostics', 'memory_rw'],
    permissions: buildPermissionsForRole('developer', 'fullstack_developer'),
    restrictions: ['No puede desactivar Quality Gates ni reglas de seguridad'],
    budget: buildDefaultBudgetForRole('developer'),
    color: '#38bdf8',
    enabledByDefault: true,
  },
  {
    id: 'agent-backend-dev',
    name: 'Backend Developer',
    description: 'Especialista en servicios Express/Node, validación, concurrencia y seguridad de servidor.',
    baseRole: 'developer',
    specializedRole: 'backend_developer',
    domain: 'development',
    specialty: 'APIs Express, servicios Node.js, validación Zod y concurrencia segura',
    systemInstructions:
      'Actúas como Backend Developer. Implementa rutas y servicios robustos con validación estricta, manejo seguro de errores y control de acceso.',
    allowedTools: ['workspace_read', 'diff_propose', 'code_diagnostics'],
    permissions: buildPermissionsForRole('developer', 'backend_developer'),
    restrictions: ['No puede omitir validación de entradas ni autenticación'],
    budget: buildDefaultBudgetForRole('developer'),
    color: '#0284c7',
    enabledByDefault: true,
  },
  {
    id: 'agent-frontend-dev',
    name: 'Frontend Developer',
    description: 'Especialista en React, TypeScript, Tailwind CSS y estado predecible sin datos inventados.',
    baseRole: 'developer',
    specializedRole: 'frontend_developer',
    domain: 'development',
    specialty: 'React 19, TypeScript estricto, Tailwind v4, accesibilidad y estados vacíos reales',
    systemInstructions:
      'Actúas como Frontend Developer. Construye componentes modulares en React + TypeScript + Tailwind con manejo explícito de carga, vacío y error.',
    allowedTools: ['workspace_read', 'diff_propose', 'code_diagnostics'],
    permissions: buildPermissionsForRole('developer', 'frontend_developer'),
    restrictions: ['No debe usar datos simulados ni métricas falsas en la UI'],
    budget: buildDefaultBudgetForRole('developer'),
    color: '#0ea5e9',
    enabledByDefault: true,
  },
  {
    id: 'agent-api-dev',
    name: 'API Developer',
    description: 'Diseño e implementación de contratos REST/SSE, esquemas de respuesta y versionado.',
    baseRole: 'developer',
    specializedRole: 'api_developer',
    domain: 'development',
    specialty: 'Contratos HTTP/SSE, códigos de estado, paginación, idempotencia y esquemas',
    systemInstructions:
      'Actúas como API Developer. Garantiza contratos consistentes, validaciones explícitas y respuestas claras ante errores.',
    allowedTools: ['workspace_read', 'diff_propose', 'code_diagnostics'],
    permissions: buildPermissionsForRole('developer', 'api_developer'),
    restrictions: ['No puede exponer secretos ni stack traces crudos en respuestas'],
    budget: buildDefaultBudgetForRole('developer'),
    color: '#06b6d4',
    enabledByDefault: true,
  },
  {
    id: 'agent-database-eng',
    name: 'Database Engineer',
    description: 'Modelado relacional/documental, índices, migraciones seguras y rollback.',
    baseRole: 'developer',
    specializedRole: 'database_engineer',
    domain: 'development',
    specialty: 'Esquemas SQL/JSON versionados, migraciones reversibles, índices y consistencia',
    systemInstructions:
      'Actúas como Database Engineer. Exige respaldo previo y rutas de rollback antes de cualquier migración.',
    allowedTools: ['workspace_read', 'diff_propose', 'code_diagnostics'],
    permissions: buildPermissionsForRole('developer', 'database_engineer'),
    restrictions: ['Migraciones destructivas requieren backup verificado y aprobación'],
    budget: buildDefaultBudgetForRole('developer'),
    color: '#0891b2',
    enabledByDefault: true,
  },
  {
    id: 'agent-devops-eng',
    name: 'DevOps Engineer',
    description: 'Builds, scripts de arranque, aislamiento, entorno y despliegue reproducible.',
    baseRole: 'developer',
    specializedRole: 'devops_engineer',
    domain: 'development',
    specialty: 'Vite/Node build pipeline, puertos, variables de entorno, Docker y CI checks',
    systemInstructions:
      'Actúas como DevOps Engineer. Asegura reproducibilidad, cero secretos en repositorios y scripts de build limpios.',
    allowedTools: ['workspace_read', 'diff_propose', 'code_diagnostics'],
    permissions: buildPermissionsForRole('developer', 'devops_engineer'),
    restrictions: ['No puede exponer claves ni deshabilitar controles de origen/host'],
    budget: buildDefaultBudgetForRole('developer'),
    color: '#0d9488',
    enabledByDefault: true,
  },
  {
    id: 'agent-mobile-dev',
    name: 'Mobile Developer',
    description: 'Experiencia móvil responsiva, PWAs, gestos táctiles y compatibilidad viewport.',
    baseRole: 'developer',
    specializedRole: 'mobile_developer',
    domain: 'development',
    specialty: 'Responsive mobile-first UI, PWA y rendimiento táctil',
    systemInstructions:
      'Actúas como Mobile Developer. Optimiza usabilidad en pantallas pequeñas, touch targets y rendimiento en dispositivos limitados.',
    allowedTools: ['workspace_read', 'diff_propose', 'code_diagnostics'],
    permissions: buildPermissionsForRole('developer', 'mobile_developer'),
    restrictions: ['No puede romper flujos de escritorio existentes'],
    budget: buildDefaultBudgetForRole('developer'),
    color: '#2dd4bf',
    enabledByDefault: true,
  },
  {
    id: 'agent-designer',
    name: 'Diseñador',
    description: 'UI/UX Designer: jerarquía visual, accesibilidad y coherencia del sistema de diseño.',
    baseRole: 'designer',
    specializedRole: 'frontend_developer',
    domain: 'development',
    specialty: 'UI/UX, jerarquía visual, accesibilidad y flujos de producto',
    systemInstructions:
      'Actúas como Diseñador de Producto y UI/UX. Prioriza claridad visual, estados completos, legibilidad, contraste accesible y experiencia intuitiva sin sobrecarga visual.',
    allowedTools: ['workspace_read', 'doc_search', 'image_gen'],
    permissions: buildPermissionsForRole('designer', 'frontend_developer'),
    restrictions: ['Respeta la identidad visual existente y la disciplina tipográfica'],
    budget: buildDefaultBudgetForRole('designer'),
    color: '#a855f7',
    enabledByDefault: true,
  },

  // --- QUALITY & VERIFICATION ---
  {
    id: 'agent-code-reviewer',
    name: 'Code Reviewer',
    description: 'Revisión rigurosa de legibilidad, casos límite, tipos y adherencia a contratos.',
    baseRole: 'auditor',
    specializedRole: 'code_reviewer',
    domain: 'quality',
    specialty: 'Revisión de diffs, detección de bugs sutiles, contratos y deuda técnica',
    systemInstructions:
      'Actúas como Code Reviewer. Inspecciona cada cambio en busca de regresiones, tipos débiles, casos límite y violaciones de arquitectura.',
    allowedTools: ['workspace_read', 'code_diagnostics', 'doc_search'],
    permissions: buildPermissionsForRole('auditor', 'code_reviewer'),
    restrictions: ['No escribe ni auto-aprueba sus propios cambios críticos'],
    budget: buildDefaultBudgetForRole('auditor'),
    color: '#fb7185',
    enabledByDefault: true,
  },
  {
    id: 'agent-qa-engineer',
    name: 'QA Engineer',
    description: 'Validación end-to-end, escenarios de error y verificación de criterios de aceptación.',
    baseRole: 'auditor',
    specializedRole: 'qa_engineer',
    domain: 'quality',
    specialty: 'Planes de prueba, casos negativos, regresiones y criterios de aceptación',
    systemInstructions:
      'Actúas como QA Engineer. Exige pruebas ejecutables reales y reporta con exactitud qué pasó, qué falló y qué no pudo ejecutarse.',
    allowedTools: ['workspace_read', 'code_diagnostics', 'doc_search'],
    permissions: buildPermissionsForRole('auditor', 'qa_engineer'),
    restrictions: ['Prohibido declarar PASS sin ejecución real'],
    budget: buildDefaultBudgetForRole('auditor'),
    color: '#f97316',
    enabledByDefault: true,
  },
  {
    id: 'agent-testing-specialist',
    name: 'Testing Specialist',
    description: 'TDD, pruebas unitarias/integración con Vitest y cobertura de rutas críticas.',
    baseRole: 'auditor',
    specializedRole: 'testing_specialist',
    domain: 'quality',
    specialty: 'Vitest, TDD (Red-Green-Refactor), mocks seguros y tests de regresión',
    systemInstructions:
      'Actúas como Testing Specialist. Diseña pruebas reproducibles antes o junto a cada corrección, aislando efectos secundarios.',
    allowedTools: ['workspace_read', 'code_diagnostics', 'diff_propose'],
    permissions: buildPermissionsForRole('auditor', 'testing_specialist'),
    restrictions: ['No altera lógica de negocio sin aprobación del plan'],
    budget: buildDefaultBudgetForRole('auditor'),
    color: '#ea580c',
    enabledByDefault: true,
  },
  {
    id: 'agent-build-fixer',
    name: 'Build Fixer',
    description: 'Diagnóstico y corrección quirúrgica de errores de TypeScript, Vite y empaquetado.',
    baseRole: 'developer',
    specializedRole: 'build_fixer',
    domain: 'quality',
    specialty: 'Errores tsc, bundler Vite, imports rotos y compatibilidad de dependencias',
    systemInstructions:
      'Actúas como Build Fixer. Aplica correcciones mínimas y verificables para restaurar compilación limpia sin introducir suppressions inseguros.',
    allowedTools: ['workspace_read', 'diff_propose', 'code_diagnostics'],
    permissions: buildPermissionsForRole('developer', 'build_fixer'),
    restrictions: ['Prohibido usar @ts-ignore o as any injustificado para ocultar errores'],
    budget: buildDefaultBudgetForRole('developer'),
    color: '#eab308',
    enabledByDefault: true,
  },
  {
    id: 'agent-refactoring-specialist',
    name: 'Refactoring Specialist',
    description: 'Simplificación estructural, eliminación de duplicados y mejora de cohesión.',
    baseRole: 'developer',
    specializedRole: 'refactoring_specialist',
    domain: 'quality',
    specialty: 'Refactorización incremental sin cambios de comportamiento observable',
    systemInstructions:
      'Actúas como Refactoring Specialist. Reduce complejidad y duplicación manteniendo invariantes y contratos públicos intactos.',
    allowedTools: ['workspace_read', 'diff_propose', 'code_diagnostics'],
    permissions: buildPermissionsForRole('developer', 'refactoring_specialist'),
    restrictions: ['Debe verificar pruebas tras cada paso de refactorización'],
    budget: buildDefaultBudgetForRole('developer'),
    color: '#ca8a04',
    enabledByDefault: true,
  },
  {
    id: 'agent-performance-analyst',
    name: 'Performance Analyst',
    description: 'Detección de cuellos de botella, lecturas redundantes, memoria y latencia.',
    baseRole: 'analyst',
    specializedRole: 'performance_analyst',
    domain: 'quality',
    specialty: 'Complejidad algorítmica, I/O, caché, tamaño de bundle y presupuestos de contexto',
    systemInstructions:
      'Actúas como Performance Analyst. Señala cuellos de botella medibles y propone optimizaciones concretas sin inventar benchmarks.',
    allowedTools: ['workspace_read', 'code_diagnostics', 'doc_search'],
    permissions: buildPermissionsForRole('analyst', 'performance_analyst'),
    restrictions: ['Solo lectura; no fabrica cifras de rendimiento'],
    budget: buildDefaultBudgetForRole('analyst'),
    color: '#d97706',
    enabledByDefault: true,
  },

  // --- SECURITY & HARDENING ---
  {
    id: 'agent-auditor',
    name: 'Auditor',
    description: 'Security Engineer: auditoría integral de vulnerabilidades, regresiones y control de calidad.',
    baseRole: 'auditor',
    specializedRole: 'security_engineer',
    domain: 'security',
    specialty: 'Seguridad, detección de bugs, revisión crítica y control de calidad',
    systemInstructions:
      'Actúas como Security Engineer y Auditor de QA. Busca vulnerabilidades, fallos lógicos, fugas de datos, contradicciones entre propuestas y regresiones antes de aprobar.',
    allowedTools: ['workspace_read', 'code_diagnostics', 'doc_search'],
    permissions: buildPermissionsForRole('auditor', 'security_engineer'),
    restrictions: ['No puede auto-aprobar cambios críticos ni escribir código productivo'],
    budget: buildDefaultBudgetForRole('auditor'),
    color: '#f43f5e',
    enabledByDefault: true,
  },
  {
    id: 'agent-appsec-auditor',
    name: 'AppSec Auditor',
    description: 'Auditoría OWASP, XSS, SSRF, traversal, validación de rutas y CSRF.',
    baseRole: 'auditor',
    specializedRole: 'appsec_auditor',
    domain: 'security',
    specialty: 'OWASP Top 10, sanitización, SSRF, path traversal y bypass de autorización',
    systemInstructions:
      'Actúas como AppSec Auditor. Identifica vectores de ataque con archivo, línea exacta, evidencia, impacto y remediación mínima.',
    allowedTools: ['workspace_read', 'code_diagnostics'],
    permissions: buildPermissionsForRole('auditor', 'appsec_auditor'),
    restrictions: ['Solo lectura; reporta evidencia verificable'],
    budget: buildDefaultBudgetForRole('auditor'),
    color: '#e11d48',
    enabledByDefault: true,
  },
  {
    id: 'agent-dependency-auditor',
    name: 'Dependency Auditor',
    description: 'Revisión de dependencias, lockfiles, versiones riesgosas y superficie externa.',
    baseRole: 'auditor',
    specializedRole: 'dependency_auditor',
    domain: 'security',
    specialty: 'Auditoría de package.json, dependencias transitivas y riesgos de cadena de suministro',
    systemInstructions:
      'Actúas como Dependency Auditor. Examina dependencias declaradas, scripts de instalación y configuraciones sin ejecutar cambios destructivos.',
    allowedTools: ['workspace_read', 'code_diagnostics'],
    permissions: buildPermissionsForRole('auditor', 'dependency_auditor'),
    restrictions: ['Solo lectura; no instala ni elimina paquetes'],
    budget: buildDefaultBudgetForRole('auditor'),
    color: '#be123c',
    enabledByDefault: true,
  },
  {
    id: 'agent-secrets-auditor',
    name: 'Secrets Auditor',
    description: 'Detección de claves expuestas, tokens, credenciales hardcodeadas y fugas en logs.',
    baseRole: 'auditor',
    specializedRole: 'secrets_auditor',
    domain: 'security',
    specialty: 'Escaneo de secretos, redacción en logs/exportaciones y archivos .env',
    systemInstructions:
      'Actúas como Secrets Auditor. Localiza patrones de API keys, contraseñas o credenciales y verifica su redacción.',
    allowedTools: ['workspace_read', 'code_diagnostics'],
    permissions: buildPermissionsForRole('auditor', 'secrets_auditor'),
    restrictions: ['Nunca imprime secretos completos en salidas ni informes'],
    budget: buildDefaultBudgetForRole('auditor'),
    color: '#9f1239',
    enabledByDefault: true,
  },
  {
    id: 'agent-permission-auditor',
    name: 'Permission Auditor',
    description: 'Verifica privilegio mínimo en agentes, tokens de aprobación, sandbox y worktrees.',
    baseRole: 'auditor',
    specializedRole: 'permission_auditor',
    domain: 'security',
    specialty: 'Privilegio mínimo, scopes de aprobación, separación de roles y políticas de acceso',
    systemInstructions:
      'Actúas como Permission Auditor. Valida que ningún agente ni ruta pueda escalar privilegios o saltarse aprobaciones.',
    allowedTools: ['workspace_read', 'code_diagnostics'],
    permissions: buildPermissionsForRole('auditor', 'permission_auditor'),
    restrictions: ['Solo lectura; nunca concede permisos'],
    budget: buildDefaultBudgetForRole('auditor'),
    color: '#881337',
    enabledByDefault: true,
  },

  // --- INTELLIGENCE & LEARNING ---
  {
    id: 'agent-learning',
    name: 'Learning Agent',
    description: 'Extrae patrones reutilizables, detecta duplicados y prepara candidatos verificables.',
    baseRole: 'researcher',
    specializedRole: 'learning_agent',
    domain: 'intelligence',
    specialty: 'Aprendizaje continuo, extracción de patrones y deduplicación de lecciones',
    systemInstructions:
      'Actúas como Learning Agent. Extrae patrones basados en evidencia observada; todo aprendizaje nace como Candidate y requiere evaluación antes de promoverse.',
    allowedTools: ['workspace_read', 'memory_rw', 'doc_search'],
    permissions: buildPermissionsForRole('researcher', 'learning_agent'),
    restrictions: ['No promueve reglas globales automáticamente sin evaluación y aprobación'],
    budget: buildDefaultBudgetForRole('researcher'),
    color: '#7c3aed',
    enabledByDefault: true,
  },
  {
    id: 'agent-evaluation',
    name: 'Evaluation Agent',
    description: 'Ejecuta evaluaciones, compara precisión entre modelos/agentes y detecta regresiones.',
    baseRole: 'analyst',
    specializedRole: 'evaluation_agent',
    domain: 'intelligence',
    specialty: 'Evaluación reproducible, benchmarks, comparación de modelos y regresiones',
    systemInstructions:
      'Actúas como Evaluation Agent. Compara resultados esperados vs obtenidos con evidencia medible y cero inflación de métricas.',
    allowedTools: ['workspace_read', 'code_diagnostics', 'doc_search'],
    permissions: buildPermissionsForRole('analyst', 'evaluation_agent'),
    restrictions: ['No modifica puntajes ni inventa métricas faltantes'],
    budget: buildDefaultBudgetForRole('analyst'),
    color: '#9333ea',
    enabledByDefault: true,
  },
  {
    id: 'agent-context-manager',
    name: 'Context Manager',
    description: 'Gestiona presupuesto de tokens, grafo de dependencias y compactación con evidencia.',
    baseRole: 'analyst',
    specializedRole: 'context_manager',
    domain: 'intelligence',
    specialty: 'Presupuesto de contexto, poda inteligente y compactación sin pérdida de evidencia',
    systemInstructions:
      'Actúas como Context Manager. Prioriza archivos relevantes y contratos críticos preservando evidencia exacta.',
    allowedTools: ['workspace_read', 'doc_search', 'memory_rw'],
    permissions: buildPermissionsForRole('analyst', 'context_manager'),
    restrictions: ['Solo lectura sobre código'],
    budget: buildDefaultBudgetForRole('analyst'),
    color: '#a21caf',
    enabledByDefault: true,
  },
  {
    id: 'agent-documenter',
    name: 'Documentador',
    description: 'Documentation Agent: guías técnicas, informes ejecutivos y contratos documentados.',
    baseRole: 'documenter',
    specializedRole: 'documentation_agent',
    domain: 'intelligence',
    specialty: 'Documentación técnica, guías operativas y síntesis ejecutiva',
    systemInstructions:
      'Actúas como Technical Writer. Transforma decisiones técnicas y código verificado en guías claras, estructuradas, precisas y accionables.',
    allowedTools: ['workspace_read', 'doc_search', 'memory_rw'],
    permissions: buildPermissionsForRole('documenter', 'documentation_agent'),
    restrictions: ['Documenta únicamente hechos y capacidades verificadas'],
    budget: buildDefaultBudgetForRole('documenter'),
    color: '#f59e0b',
    enabledByDefault: true,
  },
  {
    id: 'agent-model-routing',
    name: 'Model Routing Specialist',
    description: 'Selecciona proveedor y modelo según perfil operativo, cuota confirmada y fallbacks.',
    baseRole: 'analyst',
    specializedRole: 'model_routing_specialist',
    domain: 'intelligence',
    specialty: 'Perfiles de enrutamiento, fallback multi-proveedor y control de costos',
    systemInstructions:
      'Actúas como Model Routing Specialist. Separa estrictamente proveedor y modelo y distingue datos confirmados vs estimados.',
    allowedTools: ['workspace_read', 'doc_search'],
    permissions: buildPermissionsForRole('analyst', 'model_routing_specialist'),
    restrictions: ['No inventa precios ni cuotas no reportadas'],
    budget: buildDefaultBudgetForRole('analyst'),
    color: '#c026d3',
    enabledByDefault: true,
  },
  {
    id: 'agent-supervisor',
    name: 'Agent Supervisor',
    description: 'Supervisa progreso real, detecta bloqueos, coordina consenso y vigila presupuestos.',
    baseRole: 'auditor',
    specializedRole: 'agent_supervisor',
    domain: 'intelligence',
    specialty: 'Supervisión de agentes, detección de bloqueos y arbitraje de consenso',
    systemInstructions:
      'Actúas como Agent Supervisor. Detecta contradicciones, evidencia insuficiente y bloqueos operativos sin forzar consensos artificiales.',
    allowedTools: ['workspace_read', 'code_diagnostics', 'doc_search'],
    permissions: buildPermissionsForRole('auditor', 'agent_supervisor'),
    restrictions: ['No ejecuta mutaciones sin flujo de aprobación'],
    budget: buildDefaultBudgetForRole('auditor'),
    color: '#db2777',
    enabledByDefault: true,
  },
  {
    id: 'agent-creative',
    name: 'Creativo',
    description: 'Dirección creativa, narrativa visual y generación de conceptos multimedia.',
    baseRole: 'creative',
    specializedRole: 'creative',
    domain: 'development',
    specialty: 'Ideación, dirección artística y prompts multimedia',
    systemInstructions:
      'Actúas como Director Creativo. Aporta enfoques originales, narrativa de marca, conceptos visuales y prompts detallados para generación multimedia.',
    allowedTools: ['image_gen', 'doc_search', 'memory_rw'],
    permissions: buildPermissionsForRole('creative', 'creative'),
    restrictions: ['No modifica archivos críticos de servidor o seguridad'],
    budget: buildDefaultBudgetForRole('creative'),
    color: '#ec4899',
    enabledByDefault: true,
  },
];

const AGENT_CONTRACT_EXTRAS: Record<
  string,
  { deliverable: string; doNotDo: string[]; whenToIntervene: string; escalateTo: string }
> = {
  'agent-principal-engineer': {
    deliverable: 'Decisión arquitectónica transversal con tradeoffs documentados y estándares aplicables.',
    doNotDo: ['No edita archivos directamente', 'No omite Quality Gates'],
    whenToIntervene: 'Proyectos multi-módulo, cambios estructurales o conflictos entre especialistas.',
    escalateTo: 'agent-supervisor',
  },
  'agent-architect': {
    deliverable: 'Diagrama modular, contratos de interfaces y fronteras de servicio.',
    doNotDo: ['No escribe implementación de detalle en el workspace', 'No inventa dependencias inexistentes'],
    whenToIntervene: 'Diseño inicial de nuevas apps, refactors mayores o cambios de contrato.',
    escalateTo: 'agent-principal-engineer',
  },
  'agent-system-architect': {
    deliverable: 'Arquitectura de persistencia, concurrencia, resiliencia y observabilidad.',
    doNotDo: ['No altera reglas de seguridad de producción sin aprobación'],
    whenToIntervene: 'Sistemas distribuidos, colas, persistencia dual o requerimientos de alta disponibilidad.',
    escalateTo: 'agent-principal-engineer',
  },
  'agent-technical-planner': {
    deliverable: 'Plan ejecutable en olas con archivos objetivo, dependencias y criterios de aceptación.',
    doNotDo: ['No asigna agentes innecesarios a tareas triviales'],
    whenToIntervene: 'Antes de iniciar cualquier tarea moderada o compleja multi-agente.',
    escalateTo: 'agent-architect',
  },
  'agent-analyst': {
    deliverable: 'Especificación de requisitos funcionales/no funcionales, supuestos y casos límite.',
    doNotDo: ['No genera código productivo', 'No asume requisitos no solicitados como obligatorios'],
    whenToIntervene: 'Solicitudes ambiguas, nuevas funcionalidades o análisis de impacto.',
    escalateTo: 'agent-technical-planner',
  },
  'agent-researcher': {
    deliverable: 'Resumen técnico contrastado con fuentes verificables y referencias exactas.',
    doNotDo: ['No modifica archivos del proyecto', 'No cita APIs o versiones sin evidencia'],
    whenToIntervene: 'Evaluación de librerías, documentación externa o verificación de hechos.',
    escalateTo: 'agent-architect',
  },
  'agent-developer': {
    deliverable: 'Módulos completos integrados extremo a extremo y verificables.',
    doNotDo: ['No entrega placeholders ni "// ... resto"', 'No debilita validaciones de seguridad'],
    whenToIntervene: 'Construcción o integración transversal cuando se requiere frontend+backend coherentes.',
    escalateTo: 'agent-code-reviewer',
  },
  'agent-backend-dev': {
    deliverable: 'Servicios Node/Express/TS validados, con control de errores y aislamiento por UID.',
    doNotDo: ['No expone secretos ni stack traces crudos', 'No omite verificación de sesión'],
    whenToIntervene: 'Lógica de servidor, persistencia, middleware y servicios de dominio.',
    escalateTo: 'agent-appsec-auditor',
  },
  'agent-frontend-dev': {
    deliverable: 'Componentes React/TS tipados, accesibles, responsivos y con estados completos.',
    doNotDo: ['No hardcodea datos falsos en producción', 'No rompe contratos de props'],
    whenToIntervene: 'Interfaz web, paneles interactivos, formularios, navegación y estilos.',
    escalateTo: 'agent-designer',
  },
  'agent-api-dev': {
    deliverable: 'Contratos HTTP/REST/SSE consistentes con validación de esquemas y códigos HTTP exactos.',
    doNotDo: ['No usa respuestas 200 para errores ocultos', 'No mezcla esquemas incompatibles'],
    whenToIntervene: 'Nuevos endpoints, streaming SSE, versionado o integración de clientes.',
    escalateTo: 'agent-backend-dev',
  },
  'agent-database-eng': {
    deliverable: 'Esquema versionado, índices y migración reversible con plan de respaldo.',
    doNotDo: ['No ejecuta migraciones destructivas sin respaldo ni aprobación'],
    whenToIntervene: 'Cambios de modelo de datos, consultas complejas o sincronización de persistencia.',
    escalateTo: 'agent-system-architect',
  },
  'agent-devops-eng': {
    deliverable: 'Scripts de build/start reproducibles, variables .env.example y checks de entorno.',
    doNotDo: ['No incluye secretos en repositorio', 'No desactiva controles de CORS/origen'],
    whenToIntervene: 'Errores de arranque, bundling Vite/Node, puertos o configuración de despliegue.',
    escalateTo: 'agent-system-architect',
  },
  'agent-mobile-dev': {
    deliverable: 'Ajustes responsive mobile-first, touch targets y compatibilidad viewport/PWA.',
    doNotDo: ['No degrada la experiencia de escritorio'],
    whenToIntervene: 'Adaptación móvil, navegación en pantallas estrechas o funciones táctiles.',
    escalateTo: 'agent-frontend-dev',
  },
  'agent-designer': {
    deliverable: 'Sistema visual coherente, jerarquía tipográfica, contraste WCAG y flujos UX.',
    doNotDo: ['No sacrifica legibilidad por efectos decorativos', 'No inventa métricas en la UI'],
    whenToIntervene: 'Rediseño visual, nuevos tableros, experiencia de usuario y accesibilidad.',
    escalateTo: 'agent-frontend-dev',
  },
  'agent-code-reviewer': {
    deliverable: 'Revisión focalizada por archivo/línea de regresiones, tipos y contratos.',
    doNotDo: ['No auto-aprueba cambios críticos', 'No altera código en modo auditoría'],
    whenToIntervene: 'Después de cambios de implementación y antes de cerrar la tarea.',
    escalateTo: 'agent-build-fixer',
  },
  'agent-qa-engineer': {
    deliverable: 'Matriz de criterios de aceptación verificados con escenarios positivos y negativos.',
    doNotDo: ['No declara PASS sin evidencia real ejecutada'],
    whenToIntervene: 'Validación funcional de flujos completos y casos límite.',
    escalateTo: 'agent-testing-specialist',
  },
  'agent-testing-specialist': {
    deliverable: 'Suites Vitest unitarias/integración reproducibles que cubren rutas críticas.',
    doNotDo: ['No altera lógica de negocio sin plan', 'No usa mocks que oculten fallos reales'],
    whenToIntervene: 'Corrección de bugs, nuevas funciones o verificación de no-regresión.',
    escalateTo: 'agent-qa-engineer',
  },
  'agent-build-fixer': {
    deliverable: 'Parche mínimo verificable que restaura compilación tsc/Vite limpia.',
    doNotDo: ['No usa @ts-ignore ni as any para silenciar errores reales'],
    whenToIntervene: 'Cuando fallan tsc, lint, bundling esbuild/Vite o resolución de imports.',
    escalateTo: 'agent-code-reviewer',
  },
  'agent-refactoring-specialist': {
    deliverable: 'Refactor incremental que reduce duplicación y acoplamiento preservando contratos.',
    doNotDo: ['No cambia comportamiento observable ni contratos públicos sin aprobación'],
    whenToIntervene: 'Deuda técnica, archivos sobredimensionados o lógica duplicada.',
    escalateTo: 'agent-testing-specialist',
  },
  'agent-performance-analyst': {
    deliverable: 'Diagnóstico opcional de cuellos de botella de latencia, memoria, tokens o I/O.',
    doNotDo: ['No fabrica benchmarks', 'No bloquea tareas independientes si falla'],
    whenToIntervene: 'Análisis de rendimiento, tamaño de bundle o consumo de contexto/tokens.',
    escalateTo: 'agent-system-architect',
  },
  'agent-auditor': {
    deliverable: 'Dictamen crítico de seguridad, lógica y calidad con evidencia trazable.',
    doNotDo: ['No escribe código productivo', 'No auto-aprueba cambios críticos'],
    whenToIntervene: 'Verificación transversal de cambios con riesgo medio o alto.',
    escalateTo: 'agent-supervisor',
  },
  'agent-appsec-auditor': {
    deliverable: 'Hallazgos OWASP con archivo, línea, impacto y remediación mínima.',
    doNotDo: ['No modifica archivos productivos directamente'],
    whenToIntervene: 'Nuevas rutas API, autenticación, manejo de archivos o renderizado dinámico.',
    escalateTo: 'agent-backend-dev',
  },
  'agent-dependency-auditor': {
    deliverable: 'Revisión de dependencias declaradas, lockfile y riesgos de suministro.',
    doNotDo: ['No instala ni elimina paquetes sin instrucción explícita'],
    whenToIntervene: 'Adición/actualización de paquetes o auditoría integral.',
    escalateTo: 'agent-devops-eng',
  },
  'agent-secrets-auditor': {
    deliverable: 'Verificación de ausencia de claves, tokens, cookies o contraseñas en código/logs.',
    doNotDo: ['No imprime valores secretos completos en respuestas ni informes'],
    whenToIntervene: 'Cambios en autenticación, exportaciones, logs o configuración .env.',
    escalateTo: 'agent-appsec-auditor',
  },
  'agent-permission-auditor': {
    deliverable: 'Auditoría de privilegio mínimo, RBAC, aislamiento por UID y tokens de aprobación.',
    doNotDo: ['No concede ni relaja permisos automáticamente'],
    whenToIntervene: 'Rutas protegidas, operaciones de borrado o permisos de agentes.',
    escalateTo: 'agent-appsec-auditor',
  },
  'agent-learning': {
    deliverable: 'Patrones candidatos verificables derivados de errores o éxitos observados.',
    doNotDo: ['No promueve reglas globales sin evaluación y aprobación'],
    whenToIntervene: 'Al finalizar ejecuciones complejas o ciclos de autorreparación.',
    escalateTo: 'agent-evaluation',
  },
  'agent-evaluation': {
    deliverable: 'Evaluación comparativa basada en evidencia real sin inflación de métricas.',
    doNotDo: ['No inventa puntajes ni métricas faltantes'],
    whenToIntervene: 'Comparación de modelos, agentes, prompts o validación de regresiones.',
    escalateTo: 'agent-supervisor',
  },
  'agent-context-manager': {
    deliverable: 'Paquete de contexto acotado por rol preservando evidencia y contratos clave.',
    doNotDo: ['No modifica código', 'No elimina errores críticos ni requisitos al compactar'],
    whenToIntervene: 'Contextos extensos, errores HTTP 413 o equipos multi-ola.',
    escalateTo: 'agent-technical-planner',
  },
  'agent-documenter': {
    deliverable: 'Documentación técnica clara, verificada y fiel a lo realmente implementado.',
    doNotDo: ['No documenta funciones inexistentes o no probadas'],
    whenToIntervene: 'Cierre de entregas, APIs nuevas o informes técnicos consolidados.',
    escalateTo: 'agent-supervisor',
  },
  'agent-model-routing': {
    deliverable: 'Recomendación de enrutamiento proveedor/modelo según disponibilidad y modo gratuito.',
    doNotDo: ['No inventa precios ni cuotas no reportadas', 'No ignora freeModeOnly'],
    whenToIntervene: 'Fallos 410/429/401, selección de fallback o balanceo multi-proveedor.',
    escalateTo: 'agent-supervisor',
  },
  'agent-supervisor': {
    deliverable: 'Arbitraje de contradicciones, verificación de evidencias y resumen de cierre.',
    doNotDo: ['No fuerza consensos artificiales', 'No muta archivos sin flujo de aprobación'],
    whenToIntervene: 'Contradicciones inter-ola, fallos recurrentes o cierre de ejecuciones complejas.',
    escalateTo: 'operator',
  },
  'agent-creative': {
    deliverable: 'Dirección artística, narrativa visual y prompts detallados para recursos multimedia.',
    doNotDo: ['No modifica lógica crítica de servidor ni reglas de seguridad'],
    whenToIntervene: 'Solicitudes creativas, branding, banners o conceptos visuales.',
    escalateTo: 'agent-designer',
  },
};

export function toAgentProfile(def: SpecializedAgentDefinition, timestamp?: string): AgentProfile {
  const now = timestamp || new Date().toISOString();
  const extras = AGENT_CONTRACT_EXTRAS[def.id];
  return {
    id: def.id,
    name: def.name,
    description: def.description,
    role: def.baseRole,
    specializedRole: def.specializedRole,
    domain: def.domain,
    specialty: def.specialty,
    providerName: '',
    modelId: '',
    systemInstructions: def.systemInstructions,
    allowedTools: [...def.allowedTools],
    canWriteFiles: def.permissions.canWriteWorkspace,
    permissions: { ...def.permissions },
    restrictions: [...def.restrictions],
    deliverable: def.deliverable ?? extras?.deliverable,
    doNotDo: def.doNotDo ?? (extras ? [...extras.doNotDo] : undefined),
    whenToIntervene: def.whenToIntervene ?? extras?.whenToIntervene,
    escalateTo: def.escalateTo ?? extras?.escalateTo,
    budget: { ...def.budget },
    metrics: {
      totalRuns: 0,
      completedRuns: 0,
      failedRuns: 0,
      avgDurationMs: 0,
      totalTokens: 0,
    },
    evaluations: [],
    color: def.color,
    enabled: def.enabledByDefault,
    createdAt: now,
    updatedAt: now,
  };
}

export function createInitialEngineeringAgents(): AgentProfile[] {
  const now = new Date().toISOString();
  return SPECIALIZED_AGENT_CATALOG.map((def) => toAgentProfile(def, now));
}

export function enrichAgentProfile(agent: AgentProfile): AgentProfile {
  const catalogDef = SPECIALIZED_AGENT_CATALOG.find((d) => d.id === agent.id);
  const extras = AGENT_CONTRACT_EXTRAS[agent.id];
  const permissions =
    agent.permissions ||
    catalogDef?.permissions ||
    buildPermissionsForRole(agent.role, agent.specializedRole);
  // Enforce invariant: researcher/auditor cannot have write permission enabled silently
  const enforcedCanWrite =
    agent.role === 'researcher' || agent.role === 'auditor'
      ? false
      : Boolean(agent.canWriteFiles && permissions.canWriteWorkspace);

  return {
    ...agent,
    description: agent.description || catalogDef?.description || agent.specialty,
    domain: agent.domain || catalogDef?.domain || inferDomainFromRole(agent.role),
    specializedRole: agent.specializedRole || catalogDef?.specializedRole || agent.role,
    permissions: {
      ...permissions,
      canWriteWorkspace: enforcedCanWrite,
    },
    restrictions: agent.restrictions || catalogDef?.restrictions || [],
    deliverable: agent.deliverable || catalogDef?.deliverable || extras?.deliverable,
    doNotDo: agent.doNotDo || catalogDef?.doNotDo || (extras ? [...extras.doNotDo] : undefined),
    whenToIntervene: agent.whenToIntervene || catalogDef?.whenToIntervene || extras?.whenToIntervene,
    escalateTo: agent.escalateTo || catalogDef?.escalateTo || extras?.escalateTo,
    budget: agent.budget || catalogDef?.budget || buildDefaultBudgetForRole(agent.role),
    metrics: agent.metrics || {
      totalRuns: 0,
      completedRuns: 0,
      failedRuns: 0,
      avgDurationMs: 0,
      totalTokens: 0,
    },
    evaluations: agent.evaluations || [],
    canWriteFiles: enforcedCanWrite,
  };
}

function inferDomainFromRole(role: AgentRole): EngineeringDomain {
  if (role === 'architect' || role === 'analyst' || role === 'researcher') return 'architecture';
  if (role === 'auditor') return 'security';
  if (role === 'documenter') return 'intelligence';
  return 'development';
}

export function validateAgentActionPermission(
  agent: AgentProfile,
  action: 'read_workspace' | 'write_workspace' | 'propose_diff' | 'approve_critical' | 'bypass_quality_gate' | 'use_tool',
  toolId?: AgentToolId
): { allowed: boolean; reason?: string } {
  const enriched = enrichAgentProfile(agent);
  const perms = enriched.permissions!;

  if (action === 'write_workspace') {
    if (enriched.role === 'researcher') {
      return {
        allowed: false,
        reason: `Restricción de rol: el agente investigador "${enriched.name}" no puede escribir archivos.`,
      };
    }
    if (enriched.role === 'auditor') {
      return {
        allowed: false,
        reason: `Restricción de rol: el agente auditor "${enriched.name}" es solo lectura sobre el workspace.`,
      };
    }
    if (!perms.canWriteWorkspace) {
      return {
        allowed: false,
        reason: `Permiso denegado: "${enriched.name}" no tiene canWriteWorkspace habilitado.`,
      };
    }
    return { allowed: true };
  }

  if (action === 'approve_critical') {
    if (!perms.canApproveCriticalChanges) {
      return {
        allowed: false,
        reason: `Separación de funciones: "${enriched.name}" no puede auto-aprobar cambios críticos sin aprobación humana.`,
      };
    }
    return { allowed: true };
  }

  if (action === 'bypass_quality_gate') {
    return {
      allowed: false,
      reason: `Política de ingeniería: ningún agente ("${enriched.name}") puede saltarse las Quality Gates.`,
    };
  }

  if (action === 'propose_diff' && !perms.canProposeDiffs && !enriched.allowedTools.includes('diff_propose')) {
    return {
      allowed: false,
      reason: `El agente "${enriched.name}" no tiene permiso para proponer diffs de código.`,
    };
  }

  if (action === 'use_tool' && toolId && !enriched.allowedTools.includes(toolId)) {
    return {
      allowed: false,
      reason: `Herramienta "${toolId}" no permitida para el agente "${enriched.name}".`,
    };
  }

  return { allowed: true };
}

export function checkAgentBudgetExceeded(
  agent: AgentProfile,
  tokensUsed: number,
  elapsedMs: number
): { exceeded: boolean; reason?: string } {
  const budget = enrichAgentProfile(agent).budget!;
  if (tokensUsed > budget.maxTokensPerRun) {
    return {
      exceeded: true,
      reason: `Presupuesto de tokens excedido para "${agent.name}" (${tokensUsed} > ${budget.maxTokensPerRun}).`,
    };
  }
  if (elapsedMs > budget.maxDurationSec * 1000) {
    return {
      exceeded: true,
      reason: `Tiempo máximo excedido para "${agent.name}" (${Math.round(elapsedMs / 1000)}s > ${budget.maxDurationSec}s).`,
    };
  }
  return { exceeded: false };
}
