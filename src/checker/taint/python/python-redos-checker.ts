import {
  analyzeRegexPattern,
  ESCAPED_PLACEHOLDER,
  type EvilPatternFinding,
  type PatternAnalyzeOptions,
  type PatternExecutionMode,
} from './python-redos-pattern-analyzer'

// eslint-disable-next-line import/no-commonjs
const { PythonTaintAbstractChecker } = require('./python-taint-abstract-checker')
// eslint-disable-next-line import/no-commonjs
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')

const CHECKER_ID = 'taint_flow_python_redos'
const CWE_1333 = 'CWE-1333'
const SINK_DYNAMIC_PATTERN = 'python.redos.dynamic_pattern'
const SINK_EVIL_PATTERN = 'python.redos.evil_pattern'

const MAX_AST_DEPTH = 32
/** Conservative upper bound where even 2^N backtracking stays below ~5ms in CPython. */
const MAX_SAFE_EVIL_SUBJECT_LEN = 16

const NODE_VAR_DECL = 'VariableDeclaration'
const NODE_IDENT = 'Identifier'
const NODE_CALL = 'CallExpression'
const NODE_MEMBER = 'MemberAccess'
const NODE_ASSIGN = 'AssignmentExpression'
const NODE_IMPORT = 'ImportExpression'
const NODE_LITERAL = 'Literal'
const NODE_BINARY = 'BinaryExpression'
const NODE_UNARY = 'UnaryExpression'
const NODE_CONDITIONAL = 'ConditionalExpression'
const NODE_FUNC_DEF = 'FunctionDefinition'
const NODE_CLASS_DEF = 'ClassDefinition'
const NODE_RETURN = 'ReturnStatement'
const NODE_THROW = 'ThrowStatement'
const NODE_BREAK = 'BreakStatement'
const NODE_CONTINUE = 'ContinueStatement'
const NODE_IF = 'IfStatement'
const NODE_TRY = 'TryStatement'
const NODE_SEQUENCE = 'Sequence'
const NODE_AWAIT = 'AwaitExpression'
const NODE_OBJ = 'ObjectExpression'
const NODE_TUPLE = 'TupleExpression'
const NODE_SPREAD = 'SpreadElement'
const NODE_DEREF = 'DereferenceExpression'

const RE_MODULE_NAMES = new Set(['re', 'regex'])
const RE_EXEC_METHODS = new Set(['match', 'search', 'fullmatch', 'findall', 'finditer', 'sub', 'subn', 'split'])
const RE_ALL_FUNCS = new Set(['compile', 'escape', ...RE_EXEC_METHODS])
const RE_FLAG_CONSTS = new Set(['IGNORECASE', 'I', 'VERBOSE', 'X', 'DOTALL', 'S', 'MULTILINE', 'M'])
const RE_SUB_METHODS = new Set(['sub', 'subn'])
const TRACKED_BUILTINS = new Set(['input', 'len', 'str', 'bytes'])
const COLLECTION_COPY_METHODS = new Set(['copy'])
const COLLECTION_COPY_BUILTINS = new Set(['set', 'list', 'dict', 'frozenset'])

const COLLECTION_MUTATION_METHODS = new Set([
  'add',
  'append',
  'extend',
  'insert',
  'update',
  'setdefault',
  'pop',
  'remove',
  'clear',
  'discard',
  '__setitem__',
  '__delitem__',
])

const CATCH_ALL_EXC_NAMES = new Set(['Exception', 'BaseException'])

const ROUTE_DECORATOR_METHODS = new Set([
  'route',
  'get',
  'post',
  'put',
  'delete',
  'patch',
  'options',
  'head',
  'api_route',
  'websocket',
])

const ROUTE_DECORATOR_FUNCS = new Set([
  'api_view',
  'require_GET',
  'require_POST',
  'require_http_methods',
  'require_safe',
  'csrf_exempt',
])

const TORNADO_HTTP_METHODS = new Set(['get', 'post', 'put', 'delete', 'patch', 'head', 'options'])

const TORNADO_TAINT_METHODS = new Set([
  'get_argument',
  'get_query_argument',
  'get_body_argument',
  'get_arguments',
  'get_query_arguments',
  'get_body_arguments',
  'get_cookie',
])

const STRING_PASSTHROUGH_METHODS = new Set([
  'strip',
  'lstrip',
  'rstrip',
  'lower',
  'upper',
  'casefold',
  'title',
  'capitalize',
  'replace',
  'decode',
  'encode',
  'join',
  'splitlines',
  'split',
])

const REQUEST_PARAM_NAMES = new Set(['request', 'req'])
const TERMINATING_NODES = new Set([NODE_RETURN, NODE_THROW, NODE_BREAK, NODE_CONTINUE])

interface CallParamSpec {
  params: string[]
  required: string[]
  allowExtraKw?: boolean
  timeoutSlot?: number
  posSlot?: number
  endposSlot?: number
}

const RE_SEARCH_SPEC: CallParamSpec = { params: ['pattern', 'string', 'flags'], required: ['pattern', 'string'] }
const RE_SUB_SPEC: CallParamSpec = {
  params: ['pattern', 'repl', 'string', 'count', 'flags'],
  required: ['pattern', 'repl', 'string'],
}
const RE_SPLIT_SPEC: CallParamSpec = {
  params: ['pattern', 'string', 'maxsplit', 'flags'],
  required: ['pattern', 'string'],
}
const RE_COMP_SEARCH_SPEC: CallParamSpec = {
  params: ['string', 'pos', 'endpos'],
  required: ['string'],
  posSlot: 1,
  endposSlot: 2,
}
const RE_COMP_SUB_SPEC: CallParamSpec = { params: ['repl', 'string', 'count'], required: ['repl', 'string'] }

const RE_MODULE_SPECS: Record<string, CallParamSpec> = {
  compile: { params: ['pattern', 'flags'], required: ['pattern'] },
  escape: { params: ['pattern'], required: ['pattern'] },
  match: RE_SEARCH_SPEC,
  search: RE_SEARCH_SPEC,
  fullmatch: RE_SEARCH_SPEC,
  findall: RE_SEARCH_SPEC,
  finditer: RE_SEARCH_SPEC,
  sub: RE_SUB_SPEC,
  subn: RE_SUB_SPEC,
  split: RE_SPLIT_SPEC,
}

const RE_COMPILED_SPECS: Record<string, CallParamSpec> = {
  match: RE_COMP_SEARCH_SPEC,
  search: RE_COMP_SEARCH_SPEC,
  fullmatch: RE_COMP_SEARCH_SPEC,
  findall: RE_COMP_SEARCH_SPEC,
  finditer: RE_COMP_SEARCH_SPEC,
  sub: RE_COMP_SUB_SPEC,
  subn: RE_COMP_SUB_SPEC,
  split: { params: ['string', 'maxsplit'], required: ['string'] },
}

const REGEX_SEARCH_SPEC: CallParamSpec = {
  params: ['pattern', 'string', 'flags', 'pos', 'endpos', 'partial', 'concurrent', 'timeout', 'ignore_unused'],
  required: ['pattern', 'string'],
  allowExtraKw: true,
  timeoutSlot: 7,
  posSlot: 3,
  endposSlot: 4,
}
const REGEX_FINDALL_SPEC: CallParamSpec = {
  params: ['pattern', 'string', 'flags', 'pos', 'endpos', 'overlapped', 'concurrent', 'timeout', 'ignore_unused'],
  required: ['pattern', 'string'],
  allowExtraKw: true,
  timeoutSlot: 7,
  posSlot: 3,
  endposSlot: 4,
}
const REGEX_FINDITER_SPEC: CallParamSpec = {
  params: [
    'pattern',
    'string',
    'flags',
    'pos',
    'endpos',
    'overlapped',
    'partial',
    'concurrent',
    'timeout',
    'ignore_unused',
  ],
  required: ['pattern', 'string'],
  allowExtraKw: true,
  timeoutSlot: 8,
  posSlot: 3,
  endposSlot: 4,
}
const REGEX_SUB_SPEC: CallParamSpec = {
  params: ['pattern', 'repl', 'string', 'count', 'flags', 'pos', 'endpos', 'concurrent', 'timeout', 'ignore_unused'],
  required: ['pattern', 'repl', 'string'],
  allowExtraKw: true,
  timeoutSlot: 8,
  posSlot: 5,
  endposSlot: 6,
}
const REGEX_COMP_SEARCH_SPEC: CallParamSpec = {
  params: ['string', 'pos', 'endpos', 'partial', 'concurrent', 'timeout'],
  required: ['string'],
  allowExtraKw: true,
  timeoutSlot: 5,
  posSlot: 1,
  endposSlot: 2,
}
const REGEX_COMP_FINDALL_SPEC: CallParamSpec = {
  params: ['string', 'pos', 'endpos', 'overlapped', 'concurrent', 'timeout'],
  required: ['string'],
  allowExtraKw: true,
  timeoutSlot: 5,
  posSlot: 1,
  endposSlot: 2,
}
const REGEX_COMP_FINDITER_SPEC: CallParamSpec = {
  params: ['string', 'pos', 'endpos', 'overlapped', 'partial', 'concurrent', 'timeout'],
  required: ['string'],
  allowExtraKw: true,
  timeoutSlot: 6,
  posSlot: 1,
  endposSlot: 2,
}
const REGEX_COMP_SUB_SPEC: CallParamSpec = {
  params: ['repl', 'string', 'count', 'pos', 'endpos', 'concurrent', 'timeout'],
  required: ['repl', 'string'],
  allowExtraKw: true,
  timeoutSlot: 6,
  posSlot: 3,
  endposSlot: 4,
}

const REGEX_MODULE_SPECS: Record<string, CallParamSpec> = {
  compile: {
    params: ['pattern', 'flags', 'ignore_unused', 'cache_pattern', 'timeout'],
    required: ['pattern'],
    allowExtraKw: true,
    timeoutSlot: 4,
  },
  escape: { params: ['pattern', 'special_only', 'literal_spaces'], required: ['pattern'] },
  match: REGEX_SEARCH_SPEC,
  search: REGEX_SEARCH_SPEC,
  fullmatch: REGEX_SEARCH_SPEC,
  findall: REGEX_FINDALL_SPEC,
  finditer: REGEX_FINDITER_SPEC,
  sub: REGEX_SUB_SPEC,
  subn: REGEX_SUB_SPEC,
  split: {
    params: ['pattern', 'string', 'maxsplit', 'flags', 'concurrent', 'timeout', 'ignore_unused'],
    required: ['pattern', 'string'],
    allowExtraKw: true,
    timeoutSlot: 5,
  },
}

const REGEX_COMPILED_SPECS: Record<string, CallParamSpec> = {
  match: REGEX_COMP_SEARCH_SPEC,
  search: REGEX_COMP_SEARCH_SPEC,
  fullmatch: REGEX_COMP_SEARCH_SPEC,
  findall: REGEX_COMP_FINDALL_SPEC,
  finditer: REGEX_COMP_FINDITER_SPEC,
  sub: REGEX_COMP_SUB_SPEC,
  subn: REGEX_COMP_SUB_SPEC,
  split: {
    params: ['string', 'maxsplit', 'concurrent', 'timeout'],
    required: ['string'],
    allowExtraKw: true,
    timeoutSlot: 3,
  },
}

interface AstLocLike {
  sourcefile?: string
  start?: { line?: number; column?: number }
  end?: { line?: number; column?: number }
}

interface CatchHandlerLike {
  parameter?: Array<AstNodeLike | null | undefined>
  body?: AstNodeLike | AstNodeLike[]
}

interface AstPropLike {
  type?: string
  key?: AstNodeLike
  value?: AstNodeLike
}

interface AstNodeLike {
  type?: string
  name?: string
  value?: unknown
  operator?: string
  literalType?: string | null
  id?: { name?: string; value?: string; type?: string } | string | null
  left?: AstNodeLike
  right?: AstNodeLike
  init?: AstNodeLike | null
  test?: AstNodeLike
  callee?: AstNodeLike
  object?: AstNodeLike
  property?: AstNodeLike
  argument?: AstNodeLike
  consequent?: AstNodeLike | AstNodeLike[]
  alternative?: AstNodeLike | AstNodeLike[]
  alternate?: AstNodeLike | AstNodeLike[]
  arguments?: AstNodeLike[]
  elements?: AstNodeLike[]
  expressions?: AstNodeLike[]
  properties?: AstPropLike[]
  parameters?: Array<{ id?: { name?: string; value?: string; type?: string } | string | null }>
  body?: AstNodeLike | AstNodeLike[]
  handlers?: CatchHandlerLike[]
  finalizer?: AstNodeLike | AstNodeLike[]
  expression?: AstNodeLike
  from?: { value?: string } | null
  imported?: { name?: string; value?: string } | null
  loc?: AstLocLike
  _meta?: { decorators?: AstNodeLike[]; nodehash?: string }
}

interface TaintInfo {
  originNode: AstNodeLike
  label: string
}

interface ConstStrInfo {
  value: string
  node: AstNodeLike
  hasEscape: boolean
}

interface CollectionEntry {
  ids: Set<number>
  immutable: boolean
  trusted: boolean
  values: Set<string>
}

interface FuncImportRef {
  module: 're' | 'regex'
  fn: string
}

interface CompiledInfo {
  module: 're' | 'regex'
  patternNode: AstNodeLike
  patternStr?: string
  flags: PatternAnalyzeOptions
  isDynamic: boolean
  taint?: TaintInfo
  compileTimeoutSafe: boolean
}

interface ExprInfo {
  taint?: TaintInfo
  escapedTaint: boolean
  moduleAliases: Set<'re' | 'regex'>
  funcImports: Map<string, FuncImportRef>
  flagImports: Set<string>
  sysAlias: boolean
  argvAlias: boolean
  constStrs: Map<string, ConstStrInfo>
  templateStrs: Map<string, ConstStrInfo>
  constNum?: number
  constCollection?: CollectionEntry
  compiled: Map<string, CompiledInfo>
  lenUpperBound?: number
  isAllowlisted: boolean
}

interface GuardSet {
  lenUpperBounds: Map<string, number>
  allowlisted: Set<string>
}

interface RedosFacts {
  moduleAliases: Map<string, Set<'re' | 'regex'>>
  funcImports: Map<string, Map<string, FuncImportRef>>
  flagImports: Map<string, Set<string>>
  sysAliases: Set<string>
  argvAliases: Set<string>
  shadowedVars: Set<string>
  taintedVars: Map<string, TaintInfo>
  escapedVars: Set<string>
  constStrings: Map<string, Map<string, ConstStrInfo>>
  templateStrings: Map<string, Map<string, ConstStrInfo>>
  constNumbers: Map<string, number>
  constCollections: Map<string, CollectionEntry>
  compiledVars: Map<string, Map<string, CompiledInfo>>
  lenUpperBounds: Map<string, number>
  allowlisted: Set<string>
}

interface DeferredDef {
  stmt: AstNodeLike
  enclosingClass: boolean
}

interface FindingRecord {
  node: AstNodeLike
  originNode?: AstNodeLike
  sinkRule: string
  cwe: string
  desc: string
  entrypointName: string
  filePath: string
}

interface FileContext {
  filePath: string
  nextCollectionId: number
  shadowedTop: Set<string>
  deferredTopDefs: DeferredDef[]
  emitEnabled: boolean
  enclosingFnName: string
  inTornadoHandler: boolean
  exitCollectors: RedosFacts[][]
  throwCollectors: RedosFacts[][]
  reportedSites: Set<string>
  findings: FindingRecord[]
}

interface ResolvedReCall {
  kind: 'module' | 'compiled'
  module: 're' | 'regex'
  fn: string
  compiled?: CompiledInfo
}

interface SplitCallArgsResult {
  positional: AstNodeLike[]
  keywords: Map<string, AstNodeLike>
  hasUnknownPosSpread: boolean
  hasUnknownKwSpread: boolean
  hasDuplicateKw: boolean
}

/**
 * Create a fresh empty dataflow fact set.
 * @returns {RedosFacts} Empty facts.
 */
function createEmptyFacts(): RedosFacts {
  return {
    moduleAliases: new Map(),
    funcImports: new Map(),
    flagImports: new Map(),
    sysAliases: new Set(),
    argvAliases: new Set(),
    shadowedVars: new Set(),
    taintedVars: new Map(),
    escapedVars: new Set(),
    constStrings: new Map(),
    templateStrings: new Map(),
    constNumbers: new Map(),
    constCollections: new Map(),
    compiledVars: new Map(),
    lenUpperBounds: new Map(),
    allowlisted: new Set(),
  }
}

/**
 * Clone a map whose values are `Set`s.
 * @param src - Source map.
 * @returns {Map<string, Set<T>>} Cloned map.
 */
function cloneMapOfSets<T>(src: Map<string, Set<T>>): Map<string, Set<T>> {
  const out = new Map<string, Set<T>>()
  for (const [k, v] of src.entries()) out.set(k, new Set(v))
  return out
}

/**
 * Clone a map whose values are inner `Map`s.
 * @param src - Source map.
 * @returns {Map<string, Map<string, T>>} Cloned map.
 */
function cloneMapOfMaps<T>(src: Map<string, Map<string, T>>): Map<string, Map<string, T>> {
  const out = new Map<string, Map<string, T>>()
  for (const [k, v] of src.entries()) out.set(k, new Map(v))
  return out
}

/**
 * Clone a collection provenance map preserving shared collection IDs across aliases.
 * @param src - Source map.
 * @returns {Map<string, CollectionEntry>} Cloned map.
 */
function cloneCollections(src: Map<string, CollectionEntry>): Map<string, CollectionEntry> {
  const out = new Map<string, CollectionEntry>()
  for (const [k, v] of src.entries()) {
    out.set(k, { ids: new Set(v.ids), immutable: v.immutable, trusted: v.trusted, values: new Set(v.values) })
  }
  return out
}

/**
 * Clone a dataflow fact set so branch mutations remain isolated.
 * @param src - Source facts.
 * @returns {RedosFacts} Cloned facts.
 */
function cloneFacts(src: RedosFacts): RedosFacts {
  return {
    moduleAliases: cloneMapOfSets(src.moduleAliases),
    funcImports: cloneMapOfMaps(src.funcImports),
    flagImports: cloneMapOfSets(src.flagImports),
    sysAliases: new Set(src.sysAliases),
    argvAliases: new Set(src.argvAliases),
    shadowedVars: new Set(src.shadowedVars),
    taintedVars: new Map(src.taintedVars),
    escapedVars: new Set(src.escapedVars),
    constStrings: cloneMapOfMaps(src.constStrings),
    templateStrings: cloneMapOfMaps(src.templateStrings),
    constNumbers: new Map(src.constNumbers),
    constCollections: cloneCollections(src.constCollections),
    compiledVars: cloneMapOfMaps(src.compiledVars),
    lenUpperBounds: new Map(src.lenUpperBounds),
    allowlisted: new Set(src.allowlisted),
  }
}

/**
 * Overwrite `dst` in place with all fields from `src`.
 * @param dst - Destination facts.
 * @param src - Source facts.
 * @returns {void}
 */
function assignFacts(dst: RedosFacts, src: RedosFacts): void {
  Object.assign(dst, cloneFacts(src))
}

/**
 * Union two sets.
 * @param a - First set.
 * @param b - Second set.
 * @returns {Set<T>} Union set.
 */
function unionSet<T>(a: Set<T>, b: Set<T>): Set<T> {
  const out = new Set(a)
  for (const item of b) out.add(item)
  return out
}

/**
 * Intersect two sets.
 * @param a - First set.
 * @param b - Second set.
 * @returns {Set<T>} Intersection set.
 */
function intersectSet<T>(a: Set<T>, b: Set<T>): Set<T> {
  const out = new Set<T>()
  for (const item of a) {
    if (b.has(item)) out.add(item)
  }
  return out
}

/**
 * Order-independent union of two maps whose values are candidate `Set`s.
 * @param a - First map.
 * @param b - Second map.
 * @returns {Map<string, Set<T>>} Unioned map.
 */
function unionMapOfSets<T>(a: Map<string, Set<T>>, b: Map<string, Set<T>>): Map<string, Set<T>> {
  const out = cloneMapOfSets(a)
  for (const [k, s] of b.entries()) {
    const existing = out.get(k)
    out.set(k, existing ? unionSet(existing, s) : new Set(s))
  }
  return out
}

/**
 * Order-independent union of two maps whose values are keyed candidate `Map`s.
 * @param a - First map.
 * @param b - Second map.
 * @returns {Map<string, Map<string, T>>} Unioned map.
 */
function unionMapOfMaps<T>(
  a: Map<string, Map<string, T>>,
  b: Map<string, Map<string, T>>
): Map<string, Map<string, T>> {
  const out = cloneMapOfMaps(a)
  for (const [k, m] of b.entries()) {
    const existing = out.get(k) ?? new Map<string, T>()
    for (const [mk, mv] of m.entries()) {
      if (!existing.has(mk)) existing.set(mk, mv)
    }
    out.set(k, existing)
  }
  return out
}

/**
 * Merge two taint maps conservatively.
 * @param a - First map.
 * @param b - Second map.
 * @returns {Map<string, TaintInfo>} Merged map.
 */
function unionTaintMap(a: Map<string, TaintInfo>, b: Map<string, TaintInfo>): Map<string, TaintInfo> {
  const out = new Map(a)
  for (const [k, v] of b.entries()) {
    if (!out.has(k)) out.set(k, v)
  }
  return out
}

/**
 * Intersect two numeric maps keeping entries whose value matches strictly.
 * @param a - First map.
 * @param b - Second map.
 * @returns {Map<string, number>} Intersected map.
 */
function intersectNumbers(a: Map<string, number>, b: Map<string, number>): Map<string, number> {
  const out = new Map<string, number>()
  for (const [k, v] of a.entries()) {
    if (b.get(k) === v) out.set(k, v)
  }
  return out
}

/**
 * Intersect length upper bounds conservatively (take `Math.max` when present on both paths).
 * @param a - First bound map.
 * @param b - Second bound map.
 * @returns {Map<string, number>} Common upper bounds.
 */
function mergeLenBounds(a: Map<string, number>, b: Map<string, number>): Map<string, number> {
  const out = new Map<string, number>()
  for (const [k, va] of a.entries()) {
    const vb = b.get(k)
    if (vb !== undefined) out.set(k, Math.max(va, vb))
  }
  return out
}

/**
 * Merge two collection entries preserving ALL possible alias `ids`, while keeping
 * `trusted = true` only when every reachable branch carries a verified constant collection.
 * @param a - First entry or undefined.
 * @param b - Second entry or undefined.
 * @returns {CollectionEntry | undefined} Merged entry.
 */
function mergeCollectionEntries(
  a: CollectionEntry | undefined,
  b: CollectionEntry | undefined
): CollectionEntry | undefined {
  if (!a && !b) return undefined
  if (a && b) {
    return {
      ids: unionSet(a.ids, b.ids),
      immutable: a.immutable && b.immutable,
      trusted: a.trusted && b.trusted,
      values: unionSet(a.values, b.values),
    }
  }
  const single = (a ?? b) as CollectionEntry
  return {
    ids: new Set(single.ids),
    immutable: false,
    trusted: false,
    values: new Set(single.values),
  }
}

/**
 * Merge collection provenance maps across paths: retain possible mutable alias `ids`
 * from single branches with `trusted = false` so later alias mutations stay sound.
 * @param a - First map.
 * @param b - Second map.
 * @returns {Map<string, CollectionEntry>} Merged collection map.
 */
function intersectCollections(
  a: Map<string, CollectionEntry>,
  b: Map<string, CollectionEntry>
): Map<string, CollectionEntry> {
  const out = new Map<string, CollectionEntry>()
  const keys = unionSet(new Set(a.keys()), new Set(b.keys()))
  for (const k of keys) {
    const merged = mergeCollectionEntries(a.get(k), b.get(k))
    if (merged) out.set(k, merged)
  }
  return out
}

/**
 * Join facts from two reachable control-flow paths with order-independent candidate merging.
 * @param a - First path facts.
 * @param b - Second path facts.
 * @returns {RedosFacts} Joined facts.
 */
function mergeFacts(a: RedosFacts, b: RedosFacts): RedosFacts {
  return {
    moduleAliases: unionMapOfSets(a.moduleAliases, b.moduleAliases),
    funcImports: unionMapOfMaps(a.funcImports, b.funcImports),
    flagImports: unionMapOfSets(a.flagImports, b.flagImports),
    sysAliases: unionSet(a.sysAliases, b.sysAliases),
    argvAliases: unionSet(a.argvAliases, b.argvAliases),
    shadowedVars: unionSet(a.shadowedVars, b.shadowedVars),
    taintedVars: unionTaintMap(a.taintedVars, b.taintedVars),
    escapedVars: intersectSet(a.escapedVars, b.escapedVars),
    constStrings: unionMapOfMaps(a.constStrings, b.constStrings),
    templateStrings: unionMapOfMaps(a.templateStrings, b.templateStrings),
    constNumbers: intersectNumbers(a.constNumbers, b.constNumbers),
    constCollections: intersectCollections(a.constCollections, b.constCollections),
    compiledVars: unionMapOfMaps(a.compiledVars, b.compiledVars),
    lenUpperBounds: mergeLenBounds(a.lenUpperBounds, b.lenUpperBounds),
    allowlisted: intersectSet(a.allowlisted, b.allowlisted),
  }
}

/**
 * Merge an optional fact state with a second reachable state.
 * @param acc - Existing merged state or undefined.
 * @param next - Additional state to merge.
 * @returns {RedosFacts} Merged state.
 */
function mergeOptionalFacts(acc: RedosFacts | undefined, next: RedosFacts): RedosFacts {
  return acc ? mergeFacts(acc, next) : cloneFacts(next)
}

/**
 * Invalidate all tracked bindings and guards for a reassigned variable.
 * @param facts - Active facts mutated in place.
 * @param name - Variable name.
 * @returns {void}
 */
function invalidateVar(facts: RedosFacts, name: string): void {
  facts.moduleAliases.delete(name)
  facts.funcImports.delete(name)
  facts.flagImports.delete(name)
  facts.sysAliases.delete(name)
  facts.argvAliases.delete(name)
  facts.taintedVars.delete(name)
  facts.escapedVars.delete(name)
  facts.constStrings.delete(name)
  facts.templateStrings.delete(name)
  facts.constNumbers.delete(name)
  facts.constCollections.delete(name)
  facts.compiledVars.delete(name)
  facts.lenUpperBounds.delete(name)
  facts.allowlisted.delete(name)
}

/**
 * Invalidate a mutable collection variable and EVERY alias sharing its collection ID.
 * @param facts - Active facts mutated in place.
 * @param varName - Variable being mutated.
 * @returns {void}
 */
function invalidateCollectionAliases(facts: RedosFacts, varName: string): void {
  const entry = facts.constCollections.get(varName)
  if (!entry || entry.immutable || entry.ids.size === 0) return
  const targetIds = entry.ids
  for (const [k, v] of Array.from(facts.constCollections.entries())) {
    if (v.immutable) continue
    for (const id of targetIds) {
      if (v.ids.has(id)) {
        facts.constCollections.set(k, { ...v, trusted: false })
        break
      }
    }
  }
}

/**
 * Extract identifier string name from AST `id` field (including Literal string used by `uast4py`).
 * @param id - AST identifier, literal, or raw string.
 * @returns {string | undefined} Identifier name if available.
 */
function getAstIdName(id: AstNodeLike['id']): string | undefined {
  if (!id) return undefined
  if (typeof id === 'string') return id
  if (typeof id.name === 'string') return id.name
  if (id.type === NODE_LITERAL && typeof id.value === 'string') return id.value
  return undefined
}

/**
 * Normalize a block node or statement array into a flat array of statement nodes.
 * @param block - Block AST node or array.
 * @returns {AstNodeLike[]} Statement list.
 */
function getBlockStatements(block: AstNodeLike | AstNodeLike[] | undefined): AstNodeLike[] {
  if (!block) return []
  if (Array.isArray(block)) return block
  if (Array.isArray(block.body)) return block.body
  return [block]
}

/**
 * Unwrap Python `AwaitExpression` nodes.
 * @param node - Expression AST node.
 * @returns {AstNodeLike | undefined} Inner expression.
 */
function unwrapAwait(node: AstNodeLike | undefined): AstNodeLike | undefined {
  let cur = node
  let guard = 0
  while (cur?.type === NODE_AWAIT && guard < 8) {
    cur = cur.argument ?? cur.expression
    guard++
  }
  return cur
}

/**
 * Check whether an AST node is a string literal and return its value.
 * @param node - Candidate AST node.
 * @returns {string | undefined} Literal string value or undefined.
 */
function getStringLiteral(node: AstNodeLike | undefined): string | undefined {
  if (!node || node.type !== NODE_LITERAL) return undefined
  if (typeof node.value !== 'string') return undefined
  if (node.literalType && node.literalType !== 'string') return undefined
  return node.value
}

/**
 * Check whether an AST node is a finite number literal with recursion depth guard.
 * @param node - Candidate AST node.
 * @param depth - Current recursion depth.
 * @returns {number | undefined} Finite numeric value or undefined.
 */
function getNumberLiteral(node: AstNodeLike | undefined, depth = 0): number | undefined {
  if (!node || depth > 12) return undefined
  if (node.type === NODE_UNARY && node.operator === '-' && node.argument) {
    const inner = getNumberLiteral(node.argument, depth + 1)
    return inner !== undefined ? -inner : undefined
  }
  if (node.type !== NODE_LITERAL) return undefined
  return typeof node.value === 'number' && Number.isFinite(node.value) ? node.value : undefined
}

/**
 * Check whether an expression is deterministically non-throwing (literals, constant tuples/dicts).
 * @param node - Expression AST node.
 * @param depth - Recursion guard.
 * @returns {boolean} True when expression cannot raise a Python exception.
 */
function isDefinitelyNonThrowingExpr(node: AstNodeLike | undefined, depth = 0): boolean {
  if (!node || depth > 8) return false
  if (node.type === NODE_LITERAL) return true
  if (node.type === NODE_TUPLE && Array.isArray(node.elements)) {
    return node.elements.every((el) => isDefinitelyNonThrowingExpr(el, depth + 1))
  }
  if (node.type === NODE_OBJ && Array.isArray(node.properties)) {
    return node.properties.every(
      (p) =>
        Boolean(p) &&
        p.type !== NODE_SPREAD &&
        isDefinitelyNonThrowingExpr(p.key, depth + 1) &&
        isDefinitelyNonThrowingExpr(p.value, depth + 1)
    )
  }
  return false
}

/**
 * Extract constant string entries from a tuple element array.
 * @param elements - Tuple element nodes.
 * @returns {Set<string> | undefined} Verified constant set.
 */
function extractTupleStrings(elements: AstNodeLike[]): Set<string> | undefined {
  const out = new Set<string>()
  for (const el of elements) {
    const lit = getStringLiteral(el)
    if (lit === undefined) return undefined
    out.add(lit)
  }
  return out.size > 0 ? out : undefined
}

/**
 * Extract constant string entries from a Python set/list/dict `ObjectExpression`.
 * @param properties - Object property nodes.
 * @returns {Set<string> | undefined} Verified constant set.
 */
function extractObjectStrings(properties: AstPropLike[]): Set<string> | undefined {
  const out = new Set<string>()
  for (const prop of properties) {
    if (!prop || prop.type === NODE_SPREAD) return undefined
    const keyIsNum = prop.key?.type === NODE_LITERAL && prop.key.literalType === 'number'
    const lit = keyIsNum ? getStringLiteral(prop.value) : getStringLiteral(prop.key)
    if (lit === undefined) return undefined
    out.add(lit)
  }
  return out.size > 0 ? out : undefined
}

/**
 * Extract a verified constant set of string literals from a tuple/list/set/dict literal.
 * @param node - Candidate collection literal AST node.
 * @returns {{ values: Set<string>; immutable: boolean } | undefined} Constant collection metadata.
 */
function extractConstStringCollection(
  node: AstNodeLike | undefined
): { values: Set<string>; immutable: boolean } | undefined {
  if (!node) return undefined
  if (node.type === NODE_TUPLE && Array.isArray(node.elements)) {
    const values = extractTupleStrings(node.elements)
    return values ? { values, immutable: true } : undefined
  }
  if (node.type === NODE_OBJ && Array.isArray(node.properties)) {
    const values = extractObjectStrings(node.properties)
    return values ? { values, immutable: false } : undefined
  }
  return undefined
}

/**
 * Check whether an AST node represents an empty literal tuple, list, set, or dict.
 * @param node - Candidate spread argument node.
 * @returns {boolean} True when provably empty.
 */
function isEmptyCollectionLiteral(node: AstNodeLike | undefined): boolean {
  if (!node) return false
  if (node.type === NODE_TUPLE) return !node.elements || node.elements.length === 0
  if (node.type === NODE_OBJ) return !node.properties || node.properties.length === 0
  return false
}

/**
 * Create an empty neutral `ExprInfo`.
 * @returns {ExprInfo} Empty expression metadata.
 */
function emptyExprInfo(): ExprInfo {
  return {
    escapedTaint: false,
    moduleAliases: new Set(),
    funcImports: new Map(),
    flagImports: new Set(),
    sysAlias: false,
    argvAlias: false,
    constStrs: new Map(),
    templateStrs: new Map(),
    compiled: new Map(),
    isAllowlisted: false,
  }
}

/**
 * Build a stable key for a `CompiledInfo` candidate entry.
 * @param info - Compiled regex metadata.
 * @returns {string} Candidate key.
 */
function compiledKey(info: CompiledInfo): string {
  const line = info.patternNode.loc?.start?.line ?? 0
  const flags = `${info.flags.ignoreCase ? 'i' : ''}${info.flags.verbose ? 'x' : ''}${info.flags.dotAll ? 's' : ''}`
  return `${info.module}:${info.patternStr ?? '<dyn>'}:${flags}:${line}:${info.isDynamic ? 'd' : 's'}:${info.compileTimeoutSafe ? 't' : 'n'}`
}

/**
 * Split a normalized POSIX path into directory and basename parts.
 * @param filePath - Raw file path.
 * @returns {{ dir: string; base: string }} Directory and basename.
 */
function splitPosixPath(filePath: string): { dir: string; base: string } {
  const normalized = filePath.replace(/\\/g, '/')
  const idx = normalized.lastIndexOf('/')
  return {
    dir: idx >= 0 ? normalized.slice(0, idx) : '',
    base: idx >= 0 ? normalized.slice(idx + 1) : normalized,
  }
}

/**
 * Collect local modules (`re.py`, `regex.py`) and packages (`re/__init__.py`, `regex/__init__.py`).
 * @param fileManager - Map of project file paths to symbol IDs.
 * @returns {Map<string, Set<string>>} Map of directory path to shadowed module names.
 */
function collectLocalShadowedModules(fileManager: Record<string, unknown>): Map<string, Set<string>> {
  const shadowed = new Map<string, Set<string>>()
  const mark = (dir: string, modName: string): void => {
    const set = shadowed.get(dir) ?? new Set<string>()
    set.add(modName)
    shadowed.set(dir, set)
  }
  for (const filePath of Object.keys(fileManager)) {
    const { dir, base } = splitPosixPath(filePath)
    if (base === 're.py' || base === 'regex.py') {
      mark(dir, base.slice(0, -3))
    } else if (base === '__init__.py') {
      const parent = splitPosixPath(dir)
      if (RE_MODULE_NAMES.has(parent.base)) mark(parent.dir, parent.base)
    }
  }
  return shadowed
}

/**
 * Determine whether `modName` is shadowed by a sibling file or package in the same directory.
 * @param modName - Module name (`re` or `regex`).
 * @param filePath - Current source file path.
 * @param shadowedMap - Directory-to-shadowed map.
 * @returns {boolean} True when shadowed.
 */
function isModuleShadowed(modName: string, filePath: string, shadowedMap: Map<string, Set<string>>): boolean {
  const { dir, base } = splitPosixPath(filePath)
  if (base === `${modName}.py`) return false
  if (base === '__init__.py' && (dir === modName || dir.endsWith(`/${modName}`))) return false
  return shadowedMap.get(dir)?.has(modName) ?? false
}

/**
 * Check whether a numeric coordinate is a finite integer at or above `minVal`.
 * @param val - Candidate coordinate value.
 * @param minVal - Minimum valid value.
 * @returns {boolean} True when valid.
 */
function isValidCoord(val: unknown, minVal: number): val is number {
  return typeof val === 'number' && Number.isInteger(val) && val >= minVal
}

/**
 * Validate that an AST node has complete, finite, 1-based ordered coordinates and non-empty sourcefile.
 * @param node - AST node.
 * @returns {boolean} True when location metadata is valid.
 */
function hasValidLoc(node: AstNodeLike | undefined): boolean {
  const loc = node?.loc
  if (!loc || typeof loc.sourcefile !== 'string' || loc.sourcefile.trim().length === 0) return false
  const sl = loc.start?.line
  const sc = loc.start?.column
  const el = loc.end?.line
  const ec = loc.end?.column
  if (!isValidCoord(sl, 1) || !isValidCoord(sc, 1) || !isValidCoord(el, 1) || !isValidCoord(ec, 1)) {
    return false
  }
  return el > sl || (el === sl && ec >= sc)
}

/**
 * Build a stable deduplication key for a finding site including start column.
 * @param node - Sink AST node.
 * @param sinkRule - Rule identifier.
 * @returns {string} Deduplication key.
 */
function buildSiteKey(node: AstNodeLike, sinkRule: string): string {
  const file = node.loc?.sourcefile ?? ''
  const line = node.loc?.start?.line ?? 0
  const col = node.loc?.start?.column ?? 0
  return `${file}:${line}:${col}:${sinkRule}`
}

/**
 * Record one keyword argument node into `keywords`, returning true on duplicate keyword collision.
 * @param arg - `VariableDeclaration` keyword arg node.
 * @param keywords - Destination map.
 * @returns {boolean} True if key already existed.
 */
function recordKeywordArg(arg: AstNodeLike, keywords: Map<string, AstNodeLike>): boolean {
  const kwName = getAstIdName(arg.id)
  if (!kwName || !arg.init) return false
  const dup = keywords.has(kwName)
  keywords.set(kwName, arg.init)
  return dup
}

/**
 * Check whether an `ObjectExpression` represents an indexed list/set literal.
 * @param properties - Object property nodes.
 * @returns {boolean} True when every property has a numeric synthetic index key.
 */
function isIndexedObjectList(properties: AstPropLike[]): boolean {
  return properties.every(
    (p) => p && p.type !== NODE_SPREAD && p.key?.type === NODE_LITERAL && p.key.literalType === 'number'
  )
}

/**
 * Extract elements from a literal tuple or indexed list/set AST node.
 * @param node - Candidate spread inner node.
 * @returns {AstNodeLike[] | undefined} Element nodes if statically expandable.
 */
function extractSpreadElements(node: AstNodeLike): AstNodeLike[] | undefined {
  if (node.type === NODE_TUPLE && Array.isArray(node.elements)) return node.elements.filter(Boolean)
  if (node.type === NODE_OBJ && Array.isArray(node.properties) && isIndexedObjectList(node.properties)) {
    return node.properties.map((p) => p.value).filter((v): v is AstNodeLike => Boolean(v))
  }
  return undefined
}

/**
 * Attempt to statically expand a literal positional spread (`*(a, b)` or `*[a, b]`).
 * @param node - Spread argument inner node.
 * @param out - Split call result mutated when expandable.
 * @returns {boolean} True if statically expanded.
 */
function tryExpandPosSpread(node: AstNodeLike | undefined, out: SplitCallArgsResult): boolean {
  if (!node) return false
  if (isEmptyCollectionLiteral(node)) return true
  if (out.hasUnknownPosSpread) return false
  const elems = extractSpreadElements(node)
  if (!elems) return false
  out.positional.push(...elems)
  return true
}

/**
 * Attempt to statically expand a literal keyword spread (`**{"pattern": p}`).
 * @param node - Spread argument inner node.
 * @param out - Split call result mutated when expandable.
 * @returns {boolean} True if statically expanded.
 */
function tryExpandKwSpread(node: AstNodeLike | undefined, out: SplitCallArgsResult): boolean {
  if (!node) return false
  if (isEmptyCollectionLiteral(node)) return true
  if (node.type !== NODE_OBJ || !Array.isArray(node.properties)) return false
  const pairs: Array<[string, AstNodeLike]> = []
  for (const prop of node.properties) {
    if (!prop || prop.type === NODE_SPREAD || !prop.value) return false
    const key = getStringLiteral(prop.key)
    if (key === undefined) return false
    pairs.push([key, prop.value])
  }
  for (const [k, v] of pairs) {
    if (out.keywords.has(k)) out.hasDuplicateKw = true
    out.keywords.set(k, v)
  }
  return true
}

/**
 * Handle one raw call argument node during `splitCallArgs`.
 * Once an unknown `*args` spread appears, later positional args are NOT bound to fixed slots.
 * @param arg - Raw AST argument node.
 * @param out - Accumulated split result mutated in place.
 * @returns {void}
 */
function consumeRawCallArg(arg: AstNodeLike, out: SplitCallArgsResult): void {
  if (arg.type === NODE_DEREF) {
    if (!tryExpandPosSpread(arg.argument, out)) out.hasUnknownPosSpread = true
  } else if (arg.type === NODE_SPREAD) {
    if (!tryExpandKwSpread(arg.argument, out)) out.hasUnknownKwSpread = true
  } else if (arg.type === NODE_VAR_DECL) {
    out.hasDuplicateKw = recordKeywordArg(arg, out.keywords) || out.hasDuplicateKw
  } else if (!out.hasUnknownPosSpread) {
    out.positional.push(arg)
  }
}

/**
 * Split Python call arguments into positional, keyword, and spread flags.
 * Empty literal spreads (`*()`, `*[]`, `**{}`) are unpacked statically as no-ops.
 * @param args - Raw call argument nodes.
 * @returns {SplitCallArgsResult} Parsed argument breakdown.
 */
function splitCallArgs(args: AstNodeLike[] | undefined): SplitCallArgsResult {
  const out: SplitCallArgsResult = {
    positional: [],
    keywords: new Map<string, AstNodeLike>(),
    hasUnknownPosSpread: false,
    hasUnknownKwSpread: false,
    hasDuplicateKw: false,
  }
  for (const arg of args ?? []) {
    if (arg) consumeRawCallArg(arg, out)
  }
  return out
}

/**
 * Check whether every supplied keyword argument is recognized and non-colliding with positional slots.
 * @param split - Split call arguments.
 * @param spec - Parameter spec table entry.
 * @returns {boolean} True if all keywords are valid.
 */
function areKeywordsValid(split: SplitCallArgsResult, spec: CallParamSpec): boolean {
  for (const kw of split.keywords.keys()) {
    const idx = spec.params.indexOf(kw)
    if (idx === -1 && !spec.allowExtraKw) return false
    if (idx >= 0 && idx < split.positional.length && !split.hasUnknownPosSpread) return false
  }
  return true
}

/**
 * Check whether every required logical parameter is provided when no unknown spreads exist.
 * @param split - Split call arguments.
 * @param spec - Parameter spec table entry.
 * @returns {boolean} True if required parameters are satisfied.
 */
function areRequiredParamsPresent(split: SplitCallArgsResult, spec: CallParamSpec): boolean {
  if (split.hasUnknownPosSpread || split.hasUnknownKwSpread) return true
  return spec.required.every((req) => {
    const idx = spec.params.indexOf(req)
    return idx < split.positional.length || split.keywords.has(req)
  })
}

/**
 * Look up the exact per-library, per-operation parameter specification.
 * @param resolved - Resolved call metadata.
 * @returns {CallParamSpec | undefined} Matching spec table entry.
 */
function getCallSpec(resolved: ResolvedReCall): CallParamSpec | undefined {
  if (resolved.module === 'regex') {
    return resolved.kind === 'compiled' ? REGEX_COMPILED_SPECS[resolved.fn] : REGEX_MODULE_SPECS[resolved.fn]
  }
  return resolved.kind === 'compiled' ? RE_COMPILED_SPECS[resolved.fn] : RE_MODULE_SPECS[resolved.fn]
}

/**
 * Validate a Python `re`/`regex` call against its exact parameter table.
 * @param split - Split call arguments.
 * @param spec - Parameter table entry.
 * @returns {boolean} True when call signature is valid.
 */
function isCallSignatureValid(split: SplitCallArgsResult, spec: CallParamSpec): boolean {
  if (split.hasDuplicateKw) return false
  if (!split.hasUnknownPosSpread && split.positional.length > spec.params.length) return false
  return areKeywordsValid(split, spec) && areRequiredParamsPresent(split, spec)
}

/**
 * Check whether a single decorator AST node represents an HTTP route registration.
 * @param dec - Decorator node.
 * @returns {boolean} True when decorator marks a web endpoint.
 */
function isRouteDecoratorNode(dec: AstNodeLike | undefined): boolean {
  const target = dec?.type === NODE_CALL ? dec.callee : dec
  if (target?.type === NODE_MEMBER && target.property?.name) {
    return ROUTE_DECORATOR_METHODS.has(target.property.name)
  }
  if (target?.type === NODE_IDENT && target.name) {
    return ROUTE_DECORATOR_FUNCS.has(target.name)
  }
  return false
}

/**
 * Check whether a function definition has a web route decorator.
 * @param fnNode - `FunctionDefinition` AST node.
 * @returns {boolean} True when decorated as an HTTP endpoint.
 */
function isRouteDecorated(fnNode: AstNodeLike): boolean {
  const decorators = fnNode._meta?.decorators
  return Array.isArray(decorators) && decorators.some(isRouteDecoratorNode)
}

/**
 * Check whether a class inherits from a Tornado `RequestHandler`.
 * @param clsNode - `ClassDefinition` AST node.
 * @returns {boolean} True when class looks like a Tornado handler.
 */
function isTornadoHandlerClass(clsNode: AstNodeLike): boolean {
  const { supers } = clsNode as { supers?: AstNodeLike[] }
  if (!Array.isArray(supers)) return false
  return supers.some((s) => {
    if (s?.type === NODE_IDENT) return s.name === 'RequestHandler'
    if (s?.type === NODE_MEMBER) return s.property?.name === 'RequestHandler'
    return false
  })
}

/**
 * Check whether an `except` handler acts as a catch-all (`except:`, `except Exception`, `except BaseException`).
 * @param handler - Catch clause node.
 * @returns {boolean} True if handler catches general exceptions.
 */
function isCatchAllHandler(handler: CatchHandlerLike | undefined): boolean {
  const params = handler?.parameter
  if (!params || params.length === 0 || params.every((p) => p == null)) return true
  return params.some((p) => {
    if (!p) return true
    if (p.type === NODE_VAR_DECL && !p.init) return true
    if (p.init?.type === NODE_IDENT && p.init.name && CATCH_ALL_EXC_NAMES.has(p.init.name)) return true
    if (p.init?.type === NODE_TUPLE && Array.isArray(p.init.elements)) {
      return p.init.elements.some((el) => el?.type === NODE_IDENT && el.name && CATCH_ALL_EXC_NAMES.has(el.name))
    }
    return false
  })
}

/**
 * Record a single assignment or declaration target name into `target`.
 * @param stmt - Statement AST node.
 * @param target - Local name set.
 * @returns {void}
 */
function recordStmtTargetName(stmt: AstNodeLike, target: Set<string>): void {
  if (stmt.type === NODE_VAR_DECL && stmt.init) {
    const name = getAstIdName(stmt.id)
    if (name && name !== '*') target.add(name)
  } else if (stmt.type === NODE_ASSIGN && stmt.left?.type === NODE_IDENT && stmt.left.name) {
    target.add(stmt.left.name)
  }
}

/**
 * Collect nested statement lists inside a compound statement for local-name scanning.
 * @param stmt - Compound AST statement node.
 * @returns {AstNodeLike[][]} Child statement blocks.
 */
function getNestedBlocksForLocals(stmt: AstNodeLike): AstNodeLike[][] {
  if (stmt.type === NODE_IF) {
    return [getBlockStatements(stmt.consequent), getBlockStatements(stmt.alternative ?? stmt.alternate)]
  }
  if (stmt.type === NODE_TRY) {
    const blocks = [getBlockStatements(stmt.body), getBlockStatements(stmt.finalizer)]
    for (const h of stmt.handlers ?? []) blocks.push(getBlockStatements(h?.body))
    return blocks
  }
  if (stmt.type === NODE_SEQUENCE && Array.isArray(stmt.expressions)) return [stmt.expressions]
  if (stmt.type === 'WhileStatement' || stmt.type === 'RangeStatement') return [getBlockStatements(stmt.body)]
  return []
}

/**
 * Recursively gather local assignment/import targets without descending into nested functions.
 * @param stmts - Statement list.
 * @param target - Output set of local names.
 * @param depth - Recursion depth guard.
 * @returns {void}
 */
function walkLocalNames(stmts: AstNodeLike[], target: Set<string>, depth: number): void {
  if (depth > MAX_AST_DEPTH) return
  for (const stmt of stmts) {
    if (!stmt) continue
    if (stmt.type === NODE_FUNC_DEF || stmt.type === NODE_CLASS_DEF) {
      const defName = getAstIdName(stmt.id)
      if (defName) target.add(defName)
      continue
    }
    recordStmtTargetName(stmt, target)
    for (const childBlock of getNestedBlocksForLocals(stmt)) {
      walkLocalNames(childBlock, target, depth + 1)
    }
  }
}

/**
 * Collect local variable names assigned inside a function body.
 * @param fnNode - `FunctionDefinition` AST node.
 * @param target - Set of local names populated in place.
 * @returns {void}
 */
function collectAssignedLocals(fnNode: AstNodeLike, target: Set<string>): void {
  for (const p of fnNode.parameters ?? []) {
    const name = getAstIdName(p?.id)
    if (name) target.add(name)
  }
  walkLocalNames(getBlockStatements(fnNode.body), target, 0)
}

/**
 * Check whether an `IfStatement` unconditionally terminates along both branches.
 * @param stmt - `IfStatement` node.
 * @param checkList - Termination checker callback.
 * @returns {boolean} True if both branches terminate.
 */
function ifAlwaysTerminates(stmt: AstNodeLike, checkList: (s: AstNodeLike[]) => boolean): boolean {
  const alt = getBlockStatements(stmt.alternative ?? stmt.alternate)
  return alt.length > 0 && checkList(getBlockStatements(stmt.consequent)) && checkList(alt)
}

/**
 * Check whether a `TryStatement` unconditionally terminates along all paths.
 * @param stmt - `TryStatement` node.
 * @param checkList - Termination checker callback.
 * @returns {boolean} True if every path exits.
 */
function tryAlwaysTerminates(stmt: AstNodeLike, checkList: (s: AstNodeLike[]) => boolean): boolean {
  const finStmts = getBlockStatements(stmt.finalizer).filter(Boolean)
  if (finStmts.length > 0 && checkList(finStmts)) return true
  if (!checkList(getBlockStatements(stmt.body))) return false
  const handlers = stmt.handlers ?? []
  return handlers.length === 0 || handlers.every((h) => checkList(getBlockStatements(h?.body)))
}

/**
 * Check whether a statement list unconditionally terminates normal execution.
 * @param stmts - Statement list.
 * @param depth - Recursion depth guard.
 * @param visited - Cycle guard set.
 * @returns {boolean} True when control cannot fall through.
 */
function stmtsAlwaysTerminate(stmts: AstNodeLike[], depth = 0, visited: Set<AstNodeLike> = new Set()): boolean {
  if (depth > MAX_AST_DEPTH) return false
  const check = (inner: AstNodeLike[]): boolean => stmtsAlwaysTerminate(inner, depth + 1, visited)
  for (const stmt of stmts) {
    if (!stmt || visited.has(stmt)) continue
    visited.add(stmt)
    try {
      if (TERMINATING_NODES.has(stmt.type ?? '')) return true
      if (stmt.type === NODE_IF && ifAlwaysTerminates(stmt, check)) return true
      if (stmt.type === NODE_TRY && tryAlwaysTerminates(stmt, check)) return true
    } finally {
      visited.delete(stmt)
    }
  }
  return false
}

/**
 * Create a fresh empty `GuardSet`.
 * @returns {GuardSet} Empty guard set.
 */
function createGuardSet(): GuardSet {
  return { lenUpperBounds: new Map(), allowlisted: new Set() }
}

/**
 * Combine two `GuardSet` instances under logical AND.
 * @param a - First guard set.
 * @param b - Second guard set.
 * @returns {GuardSet} Combined guard set.
 */
function unionGuardSets(a: GuardSet, b: GuardSet): GuardSet {
  const lenUpperBounds = new Map(a.lenUpperBounds)
  for (const [k, vb] of b.lenUpperBounds.entries()) {
    const va = lenUpperBounds.get(k)
    lenUpperBounds.set(k, va === undefined ? vb : Math.min(va, vb))
  }
  return { lenUpperBounds, allowlisted: unionSet(a.allowlisted, b.allowlisted) }
}

/**
 * Combine two `GuardSet` instances under logical OR.
 * @param a - First guard set.
 * @param b - Second guard set.
 * @returns {GuardSet} Common guard set.
 */
function intersectGuardSets(a: GuardSet, b: GuardSet): GuardSet {
  return {
    lenUpperBounds: mergeLenBounds(a.lenUpperBounds, b.lenUpperBounds),
    allowlisted: intersectSet(a.allowlisted, b.allowlisted),
  }
}

/**
 * Apply guards from a `GuardSet` into `facts`.
 * @param facts - Active facts mutated in place.
 * @param guards - Guards to activate.
 * @returns {void}
 */
function applyGuards(facts: RedosFacts, guards: GuardSet): void {
  for (const [k, bound] of guards.lenUpperBounds.entries()) {
    const prev = facts.lenUpperBounds.get(k)
    facts.lenUpperBounds.set(k, prev === undefined ? bound : Math.min(prev, bound))
  }
  for (const v of guards.allowlisted) facts.allowlisted.add(v)
}

/**
 * Resolve a numeric literal or constant variable binding.
 * @param node - Expression AST node.
 * @param facts - Active facts.
 * @returns {number | undefined} Finite number value if known.
 */
function resolveConstNumber(node: AstNodeLike | undefined, facts: RedosFacts): number | undefined {
  const lit = getNumberLiteral(node)
  if (lit !== undefined) return lit
  return node?.type === NODE_IDENT && node.name ? facts.constNumbers.get(node.name) : undefined
}

/**
 * Extract the argument identifier name if `node` is unshadowed builtin `len(<ident>)`.
 * @param node - Candidate AST node.
 * @param facts - Active facts.
 * @returns {string | undefined} Argument identifier name.
 */
function extractLenCallVar(node: AstNodeLike | undefined, facts: RedosFacts): string | undefined {
  if (node?.type !== NODE_CALL) return undefined
  if (node.callee?.type !== NODE_IDENT || node.callee.name !== 'len') return undefined
  if (facts.shadowedVars.has('len')) return undefined
  const arg0 = node.arguments?.[0]
  return arg0?.type === NODE_IDENT && arg0.name ? arg0.name : undefined
}

/**
 * Classify a length bound comparison relative to `len(var) <op> bound`.
 * @param varName - Variable inside `len(...)`.
 * @param bound - Numeric bound.
 * @param op - Normalized operator.
 * @returns {{ name: string; upperBounded: boolean; maxLen: number } | undefined} Guard metadata.
 */
function classifyLenBound(
  varName: string | undefined,
  bound: number | undefined,
  op: string
): { name: string; upperBounded: boolean; maxLen: number } | undefined {
  if (!varName || bound === undefined || bound < 0) return undefined
  if (op === '<=') return { name: varName, upperBounded: true, maxLen: bound }
  if (op === '<') return { name: varName, upperBounded: true, maxLen: Math.max(0, bound - 1) }
  if (op === '>') return { name: varName, upperBounded: false, maxLen: bound }
  if (op === '>=') return { name: varName, upperBounded: false, maxLen: Math.max(0, bound - 1) }
  return undefined
}

/**
 * Reverse a relational comparison operator when flipping operand order.
 * @param op - Original operator.
 * @returns {string} Reversed operator or empty string.
 */
function flipComparisonOp(op: string): string {
  const flips: Record<string, string> = { '<': '>', '<=': '>=', '>': '<', '>=': '<=' }
  return flips[op] ?? ''
}

/**
 * Check if `test` is a length comparison against an unshadowed `len(var)` call.
 * @param test - Binary expression node.
 * @param op - Comparison operator.
 * @param facts - Active facts.
 * @returns {{ name: string; upperBounded: boolean; maxLen: number } | undefined} Bound info.
 */
function matchLengthComparison(
  test: AstNodeLike,
  op: string,
  facts: RedosFacts
): { name: string; upperBounded: boolean; maxLen: number } | undefined {
  const direct = classifyLenBound(extractLenCallVar(test.left, facts), resolveConstNumber(test.right, facts), op)
  if (direct) return direct
  return classifyLenBound(
    extractLenCallVar(test.right, facts),
    resolveConstNumber(test.left, facts),
    flipComparisonOp(op)
  )
}

/**
 * Check whether an expression references a verified constant string collection.
 * @param node - RHS of `in` / `not in`.
 * @param facts - Active facts.
 * @returns {boolean} True only for verified constant string collections.
 */
function isTrustedConstCollection(node: AstNodeLike | undefined, facts: RedosFacts): boolean {
  if (!node) return false
  if (node.type === NODE_IDENT && node.name) return Boolean(facts.constCollections.get(node.name)?.trusted)
  return extractConstStringCollection(node) !== undefined
}

/**
 * Record allowlist membership or string-equality guards on an identifier comparison.
 * @param varName - Left-hand identifier name.
 * @param op - Comparison operator.
 * @param right - Right-hand AST node.
 * @param facts - Active facts.
 * @param pos - Positive-branch guard set.
 * @param neg - Negative-branch guard set.
 * @returns {void}
 */
function applyAllowlistGuard(
  varName: string,
  op: string,
  right: AstNodeLike | undefined,
  facts: RedosFacts,
  pos: GuardSet,
  neg: GuardSet
): void {
  const isConstColl = isTrustedConstCollection(right, facts)
  if (op === 'in' && isConstColl) pos.allowlisted.add(varName)
  else if ((op === '!in' || op === 'not in') && isConstColl) neg.allowlisted.add(varName)
  else if (op === '==' && getStringLiteral(right) !== undefined) pos.allowlisted.add(varName)
  else if (op === '!=' && getStringLiteral(right) !== undefined) neg.allowlisted.add(varName)
}

/**
 * Extract guards from atomic comparisons (`len(x) <= N`, `x in CONST_ALLOWED`, `x == "lit"`).
 * @param test - Binary expression node.
 * @param op - Operator string.
 * @param facts - Active facts.
 * @returns {{ pos: GuardSet; neg: GuardSet }} Atomic guards.
 */
function extractAtomicComparisonGuards(
  test: AstNodeLike,
  op: string,
  facts: RedosFacts
): { pos: GuardSet; neg: GuardSet } {
  const pos = createGuardSet()
  const neg = createGuardSet()
  const lenTarget = matchLengthComparison(test, op, facts)
  if (lenTarget) {
    if (lenTarget.upperBounded) pos.lenUpperBounds.set(lenTarget.name, lenTarget.maxLen)
    else neg.lenUpperBounds.set(lenTarget.name, lenTarget.maxLen)
    return { pos, neg }
  }
  if (test.left?.type === NODE_IDENT && test.left.name) {
    applyAllowlistGuard(test.left.name, op, test.right, facts, pos, neg)
  }
  return { pos, neg }
}

/**
 * Extract positive-branch and negative-branch (early-return) guards with depth/cycle guards.
 * @param test - Condition AST node.
 * @param facts - Active facts.
 * @param depth - Recursion depth.
 * @param visited - Cycle guard set.
 * @returns {{ pos: GuardSet; neg: GuardSet }} Positive and negated guards.
 */
function extractConditionGuards(
  test: AstNodeLike | undefined,
  facts: RedosFacts,
  depth = 0,
  visited: Set<AstNodeLike> = new Set()
): { pos: GuardSet; neg: GuardSet } {
  if (!test || depth > MAX_AST_DEPTH || visited.has(test)) {
    return { pos: createGuardSet(), neg: createGuardSet() }
  }
  visited.add(test)
  try {
    if (test.type === NODE_UNARY && (test.operator === '!' || test.operator === 'not')) {
      const inner = extractConditionGuards(test.argument, facts, depth + 1, visited)
      return { pos: inner.neg, neg: inner.pos }
    }
    if (test.type !== NODE_BINARY) return { pos: createGuardSet(), neg: createGuardSet() }
    const op = test.operator ?? ''
    if (op === '&&' || op === 'and') {
      const l = extractConditionGuards(test.left, facts, depth + 1, visited)
      const r = extractConditionGuards(test.right, facts, depth + 1, visited)
      return { pos: unionGuardSets(l.pos, r.pos), neg: intersectGuardSets(l.neg, r.neg) }
    }
    if (op === '||' || op === 'or') {
      const l = extractConditionGuards(test.left, facts, depth + 1, visited)
      const r = extractConditionGuards(test.right, facts, depth + 1, visited)
      return { pos: intersectGuardSets(l.pos, r.pos), neg: unionGuardSets(l.neg, r.neg) }
    }
    return extractAtomicComparisonGuards(test, op, facts)
  } finally {
    visited.delete(test)
  }
}

/**
 * Build a `TaintOutputStrategy`-compatible finding object for SARIF 2.1.0 serialization.
 * @param rec - Finding record.
 * @returns {Record<string, any>} SARIF-ready finding object.
 */
function buildOutputFinding(rec: FindingRecord): Record<string, any> {
  const { node, originNode, sinkRule, cwe, desc, entrypointName, filePath } = rec
  const trace: Array<Record<string, any>> = []
  if (originNode && originNode !== node) {
    trace.push({
      file: originNode.loc?.sourcefile ?? filePath,
      line: originNode.loc?.start?.line ?? 0,
      tag: 'SOURCE: ',
      node: originNode,
    })
  }
  trace.push({
    file: filePath,
    line: node.loc?.start?.line ?? 0,
    tag: 'SINK: ',
    node,
  })
  return {
    type: CHECKER_ID,
    checkerId: CHECKER_ID,
    ruleId: sinkRule,
    issuecause: sinkRule,
    cwe,
    desc,
    severity: 1,
    sourcefile: filePath,
    line: node.loc?.start?.line ?? 0,
    node,
    sinkRule,
    sinkAttribute: [cwe],
    sinkInfo: { sinkRule, sinkAttribute: [cwe] },
    entrypoint: {
      filePath,
      functionName: entrypointName,
      attribute: entrypointName === '<module>' ? 'MODULE' : 'FUNC',
      type: 'python',
    },
    trace,
    matchedSanitizerTags: [],
    callstack: [],
  }
}

/**
 * Extract the import module/symbol string from an `ImportExpression` field.
 * @param field - `from` or `imported` field node.
 * @returns {string | undefined} String name or value.
 */
function getImportToken(field: { name?: string; value?: string } | null | undefined): string | undefined {
  if (!field) return undefined
  if (typeof field.value === 'string') return field.value
  return typeof field.name === 'string' ? field.name : undefined
}

/**
 * Apply resolved regex flag names onto `out`.
 * @param names - Flag constant names.
 * @param out - Flags accumulator mutated in place.
 * @returns {void}
 */
function applyFlagNames(names: string[], out: PatternAnalyzeOptions): void {
  for (const name of names) {
    if (name === 'I' || name === 'IGNORECASE') out.ignoreCase = true
    else if (name === 'X' || name === 'VERBOSE') out.verbose = true
    else if (name === 'S' || name === 'DOTALL') out.dotAll = true
  }
}

/**
 * Extract flag constant names referenced by a single AST leaf node.
 * @param node - Member or identifier node.
 * @param facts - Active facts.
 * @returns {string[]} Matched flag names.
 */
function extractFlagNames(node: AstNodeLike, facts: RedosFacts): string[] {
  if (node.type === NODE_MEMBER && node.object?.type === NODE_IDENT && node.object.name) {
    return facts.moduleAliases.has(node.object.name) && node.property?.name ? [node.property.name] : []
  }
  if (node.type === NODE_IDENT && node.name) {
    const imported = facts.flagImports.get(node.name)
    return imported ? Array.from(imported) : []
  }
  return []
}

/**
 * Recursively collect `ignoreCase`, `verbose`, and `dotAll` flags from bitwise OR expressions.
 * @param node - Flag expression node.
 * @param facts - Active facts.
 * @param out - Flags accumulator.
 * @param depth - Recursion guard.
 * @returns {void}
 */
function collectRegexFlags(
  node: AstNodeLike | undefined,
  facts: RedosFacts,
  out: PatternAnalyzeOptions,
  depth: number
): void {
  if (!node || depth > 8) return
  if (node.type === NODE_BINARY && node.operator === '|') {
    collectRegexFlags(node.left, facts, out, depth + 1)
    collectRegexFlags(node.right, facts, out, depth + 1)
    return
  }
  applyFlagNames(extractFlagNames(node, facts), out)
}

/**
 * Resolve a regex flag expression into analysis options.
 * @param node - Flag argument AST node.
 * @param facts - Active facts.
 * @returns {PatternAnalyzeOptions} Resolved flags.
 */
function resolveRegexFlags(node: AstNodeLike | undefined, facts: RedosFacts): PatternAnalyzeOptions {
  const out: PatternAnalyzeOptions = { ignoreCase: false, verbose: false, dotAll: false }
  collectRegexFlags(node, facts, out, 0)
  return out
}

/**
 * Return the first taint found across positional or keyword arguments.
 * @param pos - Evaluated positional args.
 * @param kw - Evaluated keyword args.
 * @returns {TaintInfo | undefined} First taint entry.
 */
function firstTaint(pos: ExprInfo[], kw: Map<string, ExprInfo>): TaintInfo | undefined {
  for (const a of pos) {
    if (a.taint) return a.taint
  }
  for (const a of kw.values()) {
    if (a.taint) return a.taint
  }
  return undefined
}

/**
 * Check whether an expression carries any non-zero literal flag value.
 * @param node - Flag AST node.
 * @param facts - Active facts.
 * @returns {boolean} True if flag expression is definitely non-zero.
 */
function isDefinitelyNonZeroFlag(node: AstNodeLike | undefined, facts: RedosFacts): boolean {
  if (!node) return false
  const num = resolveConstNumber(node, facts)
  if (num !== undefined) return num !== 0
  const flags = resolveRegexFlags(node, facts)
  return Boolean(flags.ignoreCase || flags.verbose || flags.dotAll)
}

/**
 * Substitute `{}` placeholders with template strings for simple `str.format()` checks.
 * @param fmt - Format template literal.
 * @param args - Evaluated positional format arguments.
 * @returns {string} Substituted template string.
 */
function applySimpleFormat(fmt: string, args: ExprInfo[]): string {
  let idx = 0
  return fmt.replace(/\{\}/g, () => {
    const first = args[idx]?.templateStrs.values().next().value as ConstStrInfo | undefined
    idx++
    return first?.value ?? ESCAPED_PLACEHOLDER
  })
}

/**
 * Add a `ConstStrInfo` candidate into a map keyed by exact string value.
 * @param target - Destination candidate map.
 * @param info - Candidate entry.
 * @returns {void}
 */
function addStrCandidate(target: Map<string, ConstStrInfo>, info: ConstStrInfo): void {
  if (!target.has(info.value)) target.set(info.value, info)
}

/**
 * Evaluate a `timeout` AST node against `facts` returning `'safe'`, `'unsafe'`, or `'absent'`.
 * @param node - Timeout argument AST node or undefined.
 * @param facts - Active facts.
 * @returns {'safe' | 'unsafe' | 'absent'} Timeout classification.
 */
function classifyTimeoutArg(node: AstNodeLike | undefined, facts: RedosFacts): 'safe' | 'unsafe' | 'absent' {
  if (!node) return 'absent'
  const val = resolveConstNumber(node, facts)
  if (val !== undefined && Number.isFinite(val) && val > 0) return 'safe'
  return 'unsafe'
}

/**
 * Standalone context-aware Python checker for Regular Expression Denial of Service (CWE-1333).
 * Note: local `uast4py` omits `try/else` blocks from `TryStatement` AST nodes.
 */
class PythonRedosChecker extends PythonTaintAbstractChecker {
  static hasValidLoc = hasValidLoc

  private localShadowedModules: Map<string, Set<string>> = new Map()

  private currentCtx: FileContext = this.createEmptyContext('')

  /**
   * Initialize the standalone Python ReDoS checker.
   * @param resultManager - YASA result manager instance.
   */
  constructor(resultManager: unknown) {
    super(resultManager, CHECKER_ID)
    this.entryPoints = []
    this.desc = 'Regular Expression Denial of Service (ReDoS, CWE-1333).'
  }

  /**
   * Create a fresh per-file context.
   * @param filePath - Source file path.
   * @returns {FileContext} Empty file context.
   */
  private createEmptyContext(filePath: string): FileContext {
    return {
      filePath,
      nextCollectionId: 1,
      shadowedTop: new Set(),
      deferredTopDefs: [],
      emitEnabled: true,
      enclosingFnName: '<module>',
      inTornadoHandler: false,
      exitCollectors: [],
      throwCollectors: [],
      reportedSites: new Set(),
      findings: [],
    }
  }

  /**
   * Allocate a unique collection provenance ID within the current file.
   * @returns {number} New unique ID.
   */
  private allocCollectionId(): number {
    return this.currentCtx.nextCollectionId++
  }

  /**
   * Disable default identifier taint introduction.
   * @returns {void}
   */
  triggerAtIdentifier(): void {
    // Explicit no-op: ReDoS analysis runs in triggerAtStartOfAnalyze.
  }

  /**
   * Disable default sink matching before calls.
   * @returns {void}
   */
  triggerAtFunctionCallBefore(): void {
    // Explicit no-op: ReDoS analysis runs in triggerAtStartOfAnalyze.
  }

  /**
   * Disable default return-value taint introduction.
   * @returns {void}
   */
  triggerAtFunctionCallAfter(): void {
    // Explicit no-op: ReDoS analysis runs in triggerAtStartOfAnalyze.
  }

  /**
   * Analyze every project file in `fileManager` and emit deduplicated SARIF-ready findings.
   * Resets all instance state so repeated invocations on the same checker instance are clean.
   * @param analyzer - Python analyzer instance.
   * @returns {void}
   */
  triggerAtStartOfAnalyze(analyzer: any): void {
    this.localShadowedModules = new Map()
    this.currentCtx = this.createEmptyContext('')
    const fileManager = analyzer?.topScope?.context?.files
    if (!fileManager || !analyzer?.symbolTable) return
    this.localShadowedModules = collectLocalShadowedModules(fileManager)
    const emittedGlobalKeys = new Set<string>()
    for (const [filePath, fileEntry] of Object.entries(fileManager)) {
      const unit = typeof fileEntry === 'string' ? analyzer.symbolTable.get(fileEntry) : fileEntry
      const compileUnit = (unit?.astNode ?? unit?.ast?.node) as AstNodeLike | undefined
      if (compileUnit?.type !== 'CompileUnit' || !Array.isArray(compileUnit.body)) continue
      this.emitFileRecords(this.analyzeSingleFile(filePath, compileUnit.body), emittedGlobalKeys)
    }
  }

  /**
   * Emit deduplicated findings from one analyzed file into `resultManager`.
   * @param records - Findings for the file.
   * @param emittedGlobalKeys - Cross-file deduplication set.
   * @returns {void}
   */
  private emitFileRecords(records: FindingRecord[], emittedGlobalKeys: Set<string>): void {
    for (const rec of records) {
      const key = buildSiteKey(rec.node, rec.sinkRule)
      if (emittedGlobalKeys.has(key)) continue
      const finding = buildOutputFinding(rec)
      if (!TaintOutputStrategy.isNewFinding(this.resultManager, finding)) continue
      emittedGlobalKeys.add(key)
      this.resultManager.newFinding(finding, TaintOutputStrategy.outputStrategyId)
    }
  }

  /**
   * Two-pass analyze a single Python `CompileUnit` body.
   * @param filePath - Source file path.
   * @param body - Top-level statement list.
   * @returns {FindingRecord[]} Collected findings.
   */
  private analyzeSingleFile(filePath: string, body: AstNodeLike[]): FindingRecord[] {
    const ctx = this.createEmptyContext(filePath)
    for (const modName of RE_MODULE_NAMES) {
      if (isModuleShadowed(modName, filePath, this.localShadowedModules)) ctx.shadowedTop.add(modName)
    }
    this.currentCtx = ctx
    const moduleFacts = createEmptyFacts()
    this.walkStatements(body, moduleFacts, true, 0, new Set())
    for (const def of ctx.deferredTopDefs) this.walkDeferredTopDef(def, moduleFacts)
    return ctx.findings
  }

  /**
   * Record a finding if emission is enabled and the call site has valid 1-based loc metadata.
   * @param node - Sink AST node.
   * @param sinkRule - Rule ID.
   * @param desc - Human-readable description.
   * @param originNode - Optional source/pattern definition node.
   * @returns {void}
   */
  private emitFinding(node: AstNodeLike, sinkRule: string, desc: string, originNode?: AstNodeLike): void {
    if (!this.currentCtx.emitEnabled || !hasValidLoc(node)) return
    const key = buildSiteKey(node, sinkRule)
    if (this.currentCtx.reportedSites.has(key)) return
    this.currentCtx.reportedSites.add(key)
    this.currentCtx.findings.push({
      node,
      originNode,
      sinkRule,
      cwe: CWE_1333,
      desc,
      entrypointName: this.currentCtx.enclosingFnName,
      filePath: node.loc?.sourcefile ?? this.currentCtx.filePath,
    })
  }

  /**
   * Snapshot the current state onto the innermost `throwCollectors` list.
   * @param facts - Active facts.
   * @returns {void}
   */
  private recordThrowSnapshot(facts: RedosFacts): void {
    const cols = this.currentCtx.throwCollectors
    if (cols.length > 0) cols[cols.length - 1].push(cloneFacts(facts))
  }

  /**
   * Analyze a deferred top-level function or class definition.
   * Methods inside classes resolve against `moduleFacts` (Python skips class-body scope for methods).
   * @param def - Deferred definition metadata.
   * @param moduleFacts - Top-level facts after first pass.
   * @returns {void}
   */
  private walkDeferredTopDef(def: DeferredDef, moduleFacts: RedosFacts): void {
    if (def.enclosingClass) {
      const isTornado = isTornadoHandlerClass(def.stmt)
      const clsFacts = cloneFacts(moduleFacts)
      const prevTornado = this.currentCtx.inTornadoHandler
      this.currentCtx.inTornadoHandler = isTornado
      for (const member of getBlockStatements(def.stmt.body)) {
        if (member?.type === NODE_FUNC_DEF) this.analyzeFunctionBody(member, moduleFacts, isTornado, 1)
        else if (member) this.walkSingleStatement(member, clsFacts, false, 1, new Set())
      }
      this.currentCtx.inTornadoHandler = prevTornado
      return
    }
    this.analyzeFunctionBody(def.stmt, moduleFacts, false, 1)
  }

  /**
   * Analyze a function body with isolated local shadowing, taint parameters, and collectors.
   * @param fnNode - `FunctionDefinition` AST node.
   * @param enclosingFacts - Facts from enclosing lexical scope.
   * @param inTornadoClass - True if method belongs to a Tornado `RequestHandler`.
   * @param depth - Current recursion depth.
   * @returns {void}
   */
  private analyzeFunctionBody(
    fnNode: AstNodeLike,
    enclosingFacts: RedosFacts,
    inTornadoClass: boolean,
    depth: number
  ): void {
    const fnName = getAstIdName(fnNode.id) ?? '<function>'
    const prevFn = this.currentCtx.enclosingFnName
    const prevExits = this.currentCtx.exitCollectors
    const prevThrows = this.currentCtx.throwCollectors
    this.currentCtx.enclosingFnName = fnName
    this.currentCtx.exitCollectors = []
    this.currentCtx.throwCollectors = []
    try {
      const localFacts = cloneFacts(enclosingFacts)
      const assignedLocals = new Set<string>()
      collectAssignedLocals(fnNode, assignedLocals)
      for (const localName of assignedLocals) {
        invalidateVar(localFacts, localName)
        localFacts.shadowedVars.add(localName)
      }
      this.seedFunctionParamTaint(fnNode, localFacts, inTornadoClass)
      this.walkStatements(getBlockStatements(fnNode.body), localFacts, false, depth + 1, new Set())
    } finally {
      this.currentCtx.enclosingFnName = prevFn
      this.currentCtx.exitCollectors = prevExits
      this.currentCtx.throwCollectors = prevThrows
    }
  }

  /**
   * Seed taint on HTTP request / route entrypoint parameters of a function.
   * @param fnNode - `FunctionDefinition` AST node.
   * @param facts - Local function facts.
   * @param inTornadoClass - True if method belongs to a Tornado handler.
   * @returns {void}
   */
  private seedFunctionParamTaint(fnNode: AstNodeLike, facts: RedosFacts, inTornadoClass: boolean): void {
    const fnName = getAstIdName(fnNode.id) ?? ''
    const isRoute = isRouteDecorated(fnNode)
    const isTornadoMethod = inTornadoClass && TORNADO_HTTP_METHODS.has(fnName)
    for (const param of fnNode.parameters ?? []) {
      const pName = getAstIdName(param?.id)
      if (!pName || pName === 'self' || pName === 'cls') continue
      if (isRoute || isTornadoMethod || REQUEST_PARAM_NAMES.has(pName)) {
        facts.taintedVars.set(pName, {
          originNode: (param as unknown as AstNodeLike) ?? fnNode,
          label: `param:${pName}`,
        })
      }
    }
  }

  /**
   * Walk statements sequentially and stop immediately after guaranteed termination.
   * @param stmts - Statement list.
   * @param facts - Active facts mutated in place.
   * @param isModuleTop - True at module top level.
   * @param depth - Recursion depth guard.
   * @param visited - Cycle guard set.
   * @returns {void}
   */
  private walkStatements(
    stmts: AstNodeLike[],
    facts: RedosFacts,
    isModuleTop: boolean,
    depth: number,
    visited: Set<AstNodeLike>
  ): void {
    if (depth > MAX_AST_DEPTH) return
    for (const stmt of stmts) {
      if (!stmt || visited.has(stmt)) continue
      this.walkSingleStatement(stmt, facts, isModuleTop, depth, visited)
      if (stmtsAlwaysTerminate([stmt])) return
    }
  }

  /**
   * Dispatch a single statement node to its handler.
   * @param stmt - Statement AST node.
   * @param facts - Active facts mutated in place.
   * @param isModuleTop - True at module top level.
   * @param depth - Recursion depth.
   * @param visited - Cycle guard set.
   * @returns {void}
   */
  private walkSingleStatement(
    stmt: AstNodeLike,
    facts: RedosFacts,
    isModuleTop: boolean,
    depth: number,
    visited: Set<AstNodeLike>
  ): void {
    if (depth > MAX_AST_DEPTH) return
    visited.add(stmt)
    try {
      this.dispatchStatement(stmt, facts, isModuleTop, depth, visited)
    } finally {
      visited.delete(stmt)
    }
  }

  /**
   * Route statement AST node by `type`.
   * @param stmt - Statement node.
   * @param facts - Active facts.
   * @param isModuleTop - True at module top level.
   * @param depth - Recursion depth.
   * @param visited - Cycle guard set.
   * @returns {void}
   */
  private dispatchStatement(
    stmt: AstNodeLike,
    facts: RedosFacts,
    isModuleTop: boolean,
    depth: number,
    visited: Set<AstNodeLike>
  ): void {
    switch (stmt.type) {
      case NODE_VAR_DECL:
        this.walkVarDecl(stmt, facts, depth, visited)
        return
      case NODE_ASSIGN:
        this.walkAssignment(stmt, facts, depth, visited)
        return
      case NODE_SEQUENCE:
        if (Array.isArray(stmt.expressions)) {
          this.walkStatements(stmt.expressions, facts, isModuleTop, depth + 1, visited)
        }
        return
      case NODE_IF:
        this.walkIfStatement(stmt, facts, isModuleTop, depth, visited)
        return
      case NODE_TRY:
        this.walkTryStatement(stmt, facts, isModuleTop, depth, visited)
        return
      case NODE_FUNC_DEF:
      case NODE_CLASS_DEF:
        this.walkDefStatement(stmt, facts, isModuleTop, depth)
        return
      default:
        this.walkFallbackStatement(stmt, facts, isModuleTop, depth, visited)
    }
  }

  /**
   * Handle `VariableDeclaration`, including imports and bare type annotations.
   * @param stmt - `VariableDeclaration` node.
   * @param facts - Active facts.
   * @param depth - Recursion depth.
   * @param visited - Cycle guard set.
   * @returns {void}
   */
  private walkVarDecl(stmt: AstNodeLike, facts: RedosFacts, depth: number, visited: Set<AstNodeLike>): void {
    if (!stmt.init) return
    const targetName = getAstIdName(stmt.id)
    if (stmt.init.type === NODE_IMPORT) {
      this.recordImport(targetName, stmt.init, facts)
      return
    }
    if (!isDefinitelyNonThrowingExpr(stmt.init)) this.recordThrowSnapshot(facts)
    const info = this.evalExpr(stmt.init, facts, depth + 1, visited)
    if (targetName) this.applyBinding(targetName, info, facts)
  }

  /**
   * Record `import re`, `import regex`, `from re import ...`, `from sys import argv`.
   * @param localName - Local bound identifier name (or `*`).
   * @param importNode - `ImportExpression` AST node.
   * @param facts - Active facts mutated in place.
   * @returns {void}
   */
  private recordImport(localName: string | undefined, importNode: AstNodeLike, facts: RedosFacts): void {
    const fromMod = getImportToken(importNode.from)
    const imported = getImportToken(importNode.imported)
    if (!fromMod && imported) {
      this.recordModuleImport(localName ?? imported, imported, facts)
      return
    }
    if (!fromMod || !imported) return
    this.recordFromImport(localName, fromMod, imported, facts)
  }

  /**
   * Record a bare module import (`import re [as rx]`, `import regex`, `import sys`).
   * @param localName - Local alias name.
   * @param modName - Imported module name.
   * @param facts - Active facts.
   * @returns {void}
   */
  private recordModuleImport(localName: string, modName: string, facts: RedosFacts): void {
    invalidateVar(facts, localName)
    if (RE_MODULE_NAMES.has(modName) && !this.currentCtx.shadowedTop.has(modName)) {
      facts.moduleAliases.set(localName, new Set([modName as 're' | 'regex']))
    } else if (modName === 'sys') {
      facts.sysAliases.add(localName)
    }
  }

  /**
   * Record a `from <mod> import <symbol> [as alias]` statement.
   * Always invalidates destination binding BEFORE checking if `fromMod` is a regex module.
   * @param localName - Bound alias or `*`.
   * @param fromMod - Source module name.
   * @param imported - Imported attribute name or `*`.
   * @param facts - Active facts.
   * @returns {void}
   */
  private recordFromImport(localName: string | undefined, fromMod: string, imported: string, facts: RedosFacts): void {
    const bound = localName ?? imported
    if (imported !== '*') invalidateVar(facts, bound)
    if (fromMod === 'sys' && imported === 'argv') {
      facts.argvAliases.add(bound)
      return
    }
    if (!RE_MODULE_NAMES.has(fromMod) || this.currentCtx.shadowedTop.has(fromMod)) return
    const mod = fromMod as 're' | 'regex'
    if (imported === '*') {
      for (const fn of RE_ALL_FUNCS) {
        const inner = facts.funcImports.get(fn) ?? new Map<string, FuncImportRef>()
        inner.set(`${mod}.${fn}`, { module: mod, fn })
        facts.funcImports.set(fn, inner)
      }
      for (const fl of RE_FLAG_CONSTS) {
        const inner = facts.flagImports.get(fl) ?? new Set<string>()
        inner.add(fl)
        facts.flagImports.set(fl, inner)
      }
      return
    }
    if (RE_ALL_FUNCS.has(imported)) {
      facts.funcImports.set(bound, new Map([[`${mod}.${imported}`, { module: mod, fn: imported }]]))
    } else if (RE_FLAG_CONSTS.has(imported)) {
      facts.flagImports.set(bound, new Set([imported]))
    }
  }

  /**
   * Handle `AssignmentExpression` skipping throw snapshots for deterministic non-throwing literals.
   * Invalidates ALL collection aliases when a subscript assignment mutates a mutable collection.
   * @param stmt - `AssignmentExpression` node.
   * @param facts - Active facts.
   * @param depth - Recursion depth.
   * @param visited - Cycle guard set.
   * @returns {void}
   */
  private walkAssignment(stmt: AstNodeLike, facts: RedosFacts, depth: number, visited: Set<AstNodeLike>): void {
    const isSimpleIdentStore = stmt.left?.type === NODE_IDENT && Boolean(stmt.left.name)
    if (!isSimpleIdentStore || !isDefinitelyNonThrowingExpr(stmt.right)) this.recordThrowSnapshot(facts)
    const info = this.evalExpr(stmt.right, facts, depth + 1, visited)
    if (stmt.left?.type === NODE_IDENT && stmt.left.name) {
      this.applyBinding(stmt.left.name, info, facts)
    } else if (stmt.left?.type === NODE_MEMBER && stmt.left.object?.type === NODE_IDENT && stmt.left.object.name) {
      invalidateCollectionAliases(facts, stmt.left.object.name)
    } else if (stmt.left?.type === NODE_TUPLE && Array.isArray(stmt.left.elements)) {
      for (const el of stmt.left.elements) {
        if (el?.type === NODE_IDENT && el.name) invalidateVar(facts, el.name)
      }
    }
  }

  /**
   * Copy alias and import bindings from `info` onto `name` in `facts`.
   * @param name - Variable name.
   * @param info - Evaluated RHS info.
   * @param facts - Active facts.
   * @returns {void}
   */
  private applyAliasBindings(name: string, info: ExprInfo, facts: RedosFacts): void {
    if (info.moduleAliases.size > 0) facts.moduleAliases.set(name, new Set(info.moduleAliases))
    if (info.funcImports.size > 0) facts.funcImports.set(name, new Map(info.funcImports))
    if (info.flagImports.size > 0) facts.flagImports.set(name, new Set(info.flagImports))
    if (info.sysAlias) facts.sysAliases.add(name)
    if (info.argvAlias) facts.argvAliases.add(name)
  }

  /**
   * Bind evaluated expression facts to a variable name, preserving aliases and marking shadowed builtins.
   * @param name - Variable name.
   * @param info - Evaluated RHS info.
   * @param facts - Active facts.
   * @returns {void}
   */
  private applyBinding(name: string, info: ExprInfo, facts: RedosFacts): void {
    invalidateVar(facts, name)
    if (TRACKED_BUILTINS.has(name)) facts.shadowedVars.add(name)
    if (info.taint) facts.taintedVars.set(name, info.taint)
    if (info.escapedTaint) facts.escapedVars.add(name)
    this.applyAliasBindings(name, info, facts)
    if (info.constStrs.size > 0) facts.constStrings.set(name, new Map(info.constStrs))
    if (info.templateStrs.size > 0) facts.templateStrings.set(name, new Map(info.templateStrs))
    if (info.constNum !== undefined) facts.constNumbers.set(name, info.constNum)
    if (info.constCollection) {
      facts.constCollections.set(name, {
        ids: new Set(info.constCollection.ids),
        immutable: info.constCollection.immutable,
        trusted: info.constCollection.trusted,
        values: new Set(info.constCollection.values),
      })
    }
    if (info.compiled.size > 0) facts.compiledVars.set(name, new Map(info.compiled))
    if (info.lenUpperBound !== undefined) facts.lenUpperBounds.set(name, info.lenUpperBound)
    if (info.isAllowlisted) facts.allowlisted.add(name)
  }

  /**
   * Handle `IfStatement` with positive/negative guard propagation and throw snapshot on test.
   * @param stmt - `IfStatement` node.
   * @param facts - Active facts updated in place.
   * @param isModuleTop - True at module top level.
   * @param depth - Recursion depth.
   * @param visited - Cycle guard set.
   * @returns {void}
   */
  private walkIfStatement(
    stmt: AstNodeLike,
    facts: RedosFacts,
    isModuleTop: boolean,
    depth: number,
    visited: Set<AstNodeLike>
  ): void {
    if (!isDefinitelyNonThrowingExpr(stmt.test)) this.recordThrowSnapshot(facts)
    this.evalExpr(stmt.test, facts, depth + 1, visited)
    const guards = extractConditionGuards(stmt.test, facts)
    const consStmts = getBlockStatements(stmt.consequent)
    const altStmts = getBlockStatements(stmt.alternative ?? stmt.alternate)
    const consFacts = cloneFacts(facts)
    applyGuards(consFacts, guards.pos)
    this.walkStatements(consStmts, consFacts, isModuleTop, depth + 1, visited)
    const altFacts = cloneFacts(facts)
    applyGuards(altFacts, guards.neg)
    this.walkStatements(altStmts, altFacts, isModuleTop, depth + 1, visited)
    const consExits = stmtsAlwaysTerminate(consStmts)
    const altExits = altStmts.length > 0 && stmtsAlwaysTerminate(altStmts)
    if (consExits && !altExits) assignFacts(facts, altFacts)
    else if (altExits && !consExits) assignFacts(facts, consFacts)
    else assignFacts(facts, mergeFacts(consFacts, altFacts))
  }

  /**
   * Handle `TryStatement` accurately: skip unreachable handlers when `try` cannot throw,
   * ignore empty `uast4py` finalizer blocks, and forward surviving abnormal states through `finally`.
   * @param stmt - `TryStatement` node.
   * @param facts - Active facts updated in place.
   * @param isModuleTop - True at module top level.
   * @param depth - Recursion depth.
   * @param visited - Cycle guard set.
   * @returns {void}
   */
  private walkTryStatement(
    stmt: AstNodeLike,
    facts: RedosFacts,
    isModuleTop: boolean,
    depth: number,
    visited: Set<AstNodeLike>
  ): void {
    const tryStmts = getBlockStatements(stmt.body)
    const tryFacts = cloneFacts(facts)
    const tryThrows: RedosFacts[] = []
    const localExits: RedosFacts[] = []
    this.currentCtx.throwCollectors.push(tryThrows)
    this.currentCtx.exitCollectors.push(localExits)
    let bodyExits = false
    try {
      this.walkStatements(tryStmts, tryFacts, isModuleTop, depth + 1, visited)
      bodyExits = stmtsAlwaysTerminate(tryStmts)
    } finally {
      this.currentCtx.throwCollectors.pop()
      this.currentCtx.exitCollectors.pop()
    }
    let postNormal: RedosFacts | undefined = bodyExits ? undefined : cloneFacts(tryFacts)
    const handlers = stmt.handlers ?? []
    const hasCatchAll = handlers.some(isCatchAllHandler)
    const handlerThrows: RedosFacts[] = []
    const handlerExits: RedosFacts[] = []
    if (tryThrows.length > 0) {
      const baseHandlerState = this.combineStates(tryThrows) ?? cloneFacts(tryFacts)
      for (const h of handlers) {
        postNormal = this.walkCatchHandler(
          h,
          baseHandlerState,
          postNormal,
          handlerThrows,
          handlerExits,
          isModuleTop,
          depth,
          visited
        )
      }
    }
    const propagatedThrows = hasCatchAll ? handlerThrows : [...tryThrows, ...handlerThrows]
    const allExits = [...localExits, ...handlerExits]
    const finStmts = getBlockStatements(stmt.finalizer).filter(Boolean)
    if (finStmts.length > 0) {
      this.runFinallyChannels(finStmts, postNormal, allExits, propagatedThrows, facts, isModuleTop, depth, visited)
      return
    }
    for (const ex of allExits) this.pushOuterExit(ex)
    for (const th of propagatedThrows) this.recordThrowSnapshot(th)
    assignFacts(facts, postNormal ?? this.combineStates([...allExits, ...propagatedThrows]) ?? cloneFacts(tryFacts))
  }

  /**
   * Run a non-empty `finally` block independently on normal, early-exit, and throw channels,
   * forwarding surviving abnormal states unless `finally` unconditionally terminates.
   * @param finStmts - Non-empty finalizer statement list.
   * @param postNormal - Normal continuation state or undefined.
   * @param exits - Early-return exit states entering `finally`.
   * @param throws - Uncaught exception states entering `finally`.
   * @param facts - Destination facts updated in place.
   * @param isModuleTop - True at module top level.
   * @param depth - Recursion depth.
   * @param visited - Cycle guard set.
   * @returns {void}
   */
  private runFinallyChannels(
    finStmts: AstNodeLike[],
    postNormal: RedosFacts | undefined,
    exits: RedosFacts[],
    throws: RedosFacts[],
    facts: RedosFacts,
    isModuleTop: boolean,
    depth: number,
    visited: Set<AstNodeLike>
  ): void {
    const finTerminates = stmtsAlwaysTerminate(finStmts)
    let outNormal: RedosFacts | undefined
    if (postNormal) {
      const fState = cloneFacts(postNormal)
      this.walkStatements(finStmts, fState, isModuleTop, depth + 1, visited)
      outNormal = fState
    }
    const finAbnormalOut: RedosFacts[] = []
    for (const ex of exits) {
      const fEx = cloneFacts(ex)
      this.walkStatements(finStmts, fEx, isModuleTop, depth + 1, visited)
      finAbnormalOut.push(fEx)
      if (!finTerminates) this.pushOuterExit(fEx)
    }
    for (const th of throws) {
      const fTh = cloneFacts(th)
      this.walkStatements(finStmts, fTh, isModuleTop, depth + 1, visited)
      finAbnormalOut.push(fTh)
      if (!finTerminates) this.recordThrowSnapshot(fTh)
    }
    if (outNormal) assignFacts(facts, outNormal)
    else assignFacts(facts, this.combineStates(finAbnormalOut) ?? cloneFacts(facts))
  }

  /**
   * Push an exit state onto an enclosing `exitCollectors` slot if one exists.
   * @param state - Exiting path facts.
   * @returns {void}
   */
  private pushOuterExit(state: RedosFacts): void {
    const cols = this.currentCtx.exitCollectors
    if (cols.length > 0) cols[cols.length - 1].push(cloneFacts(state))
  }

  /**
   * Merge an array of reachable fact snapshots into one combined state.
   * @param states - List of fact states.
   * @returns {RedosFacts | undefined} Combined state or undefined if empty.
   */
  private combineStates(states: RedosFacts[]): RedosFacts | undefined {
    let acc: RedosFacts | undefined
    for (const s of states) acc = mergeOptionalFacts(acc, s)
    return acc
  }

  /**
   * Walk a single `except` handler and collect its normal, exit, and throw continuations.
   * @param handler - Catch clause node.
   * @param baseState - Entry facts for handler.
   * @param postNormal - Existing normal continuation.
   * @param handlerThrows - Throw collector for handler.
   * @param handlerExits - Exit collector for handler.
   * @param isModuleTop - True at module top level.
   * @param depth - Recursion depth.
   * @param visited - Cycle guard set.
   * @returns {RedosFacts | undefined} Updated normal continuation.
   */
  private walkCatchHandler(
    handler: CatchHandlerLike | undefined,
    baseState: RedosFacts,
    postNormal: RedosFacts | undefined,
    handlerThrows: RedosFacts[],
    handlerExits: RedosFacts[],
    isModuleTop: boolean,
    depth: number,
    visited: Set<AstNodeLike>
  ): RedosFacts | undefined {
    const hStmts = getBlockStatements(handler?.body)
    const hFacts = cloneFacts(baseState)
    for (const param of handler?.parameter ?? []) {
      const name = getAstIdName(param?.id)
      if (name) invalidateVar(hFacts, name)
    }
    this.currentCtx.throwCollectors.push(handlerThrows)
    this.currentCtx.exitCollectors.push(handlerExits)
    try {
      this.walkStatements(hStmts, hFacts, isModuleTop, depth + 1, visited)
    } finally {
      this.currentCtx.throwCollectors.pop()
      this.currentCtx.exitCollectors.pop()
    }
    if (stmtsAlwaysTerminate(hStmts)) return postNormal
    return mergeOptionalFacts(postNormal, hFacts)
  }

  /**
   * Defer top-level definitions for pass two; analyze nested definitions inline.
   * @param stmt - Function or class definition AST node.
   * @param facts - Enclosing facts.
   * @param isModuleTop - True at module top level.
   * @param depth - Recursion depth.
   * @returns {void}
   */
  private walkDefStatement(stmt: AstNodeLike, facts: RedosFacts, isModuleTop: boolean, depth: number): void {
    const defName = getAstIdName(stmt.id)
    if (defName) {
      invalidateVar(facts, defName)
      facts.shadowedVars.add(defName)
    }
    if (isModuleTop) {
      this.currentCtx.deferredTopDefs.push({ stmt, enclosingClass: stmt.type === NODE_CLASS_DEF })
      return
    }
    if (stmt.type === NODE_FUNC_DEF) {
      this.analyzeFunctionBody(stmt, facts, this.currentCtx.inTornadoHandler, depth)
    }
  }

  /**
   * Handle expression, return, throw, and loop statements.
   * @param stmt - Statement AST node.
   * @param facts - Active facts.
   * @param isModuleTop - True at module top level.
   * @param depth - Recursion depth.
   * @param visited - Cycle guard set.
   * @returns {void}
   */
  private walkFallbackStatement(
    stmt: AstNodeLike,
    facts: RedosFacts,
    isModuleTop: boolean,
    depth: number,
    visited: Set<AstNodeLike>
  ): void {
    if (stmt.type === 'ExpressionStatement') {
      if (!isDefinitelyNonThrowingExpr(stmt.expression)) this.recordThrowSnapshot(facts)
      this.evalExpr(stmt.expression, facts, depth + 1, visited)
    } else if (stmt.type === NODE_RETURN || stmt.type === NODE_THROW) {
      if (!isDefinitelyNonThrowingExpr(stmt.argument)) this.recordThrowSnapshot(facts)
      this.evalExpr(stmt.argument, facts, depth + 1, visited)
      if (stmt.type === NODE_THROW) this.recordThrowSnapshot(facts)
      else this.pushOuterExit(facts)
    } else if (stmt.type === 'RangeStatement' || stmt.type === 'WhileStatement') {
      const header = stmt.right ?? stmt.test
      if (!isDefinitelyNonThrowingExpr(header)) this.recordThrowSnapshot(facts)
      this.evalExpr(header, facts, depth + 1, visited)
      const loopFacts = cloneFacts(facts)
      this.walkStatements(getBlockStatements(stmt.body), loopFacts, isModuleTop, depth + 1, visited)
      assignFacts(facts, mergeFacts(facts, loopFacts))
    }
  }

  /**
   * Evaluate a collection literal node and walk its child expressions for nested sinks.
   * @param node - `ObjectExpression` or `TupleExpression` node.
   * @param facts - Active facts.
   * @param depth - Recursion depth.
   * @param visited - Cycle guard set.
   * @returns {ExprInfo} Metadata with allocated collection provenance ID.
   */
  private evalCollectionLiteral(
    node: AstNodeLike,
    facts: RedosFacts,
    depth: number,
    visited: Set<AstNodeLike>
  ): ExprInfo {
    const info = emptyExprInfo()
    const extracted = extractConstStringCollection(node)
    if (extracted) {
      info.constCollection = {
        ids: new Set([this.allocCollectionId()]),
        immutable: extracted.immutable,
        trusted: true,
        values: extracted.values,
      }
    }
    if (node.type === NODE_OBJ) {
      for (const prop of node.properties ?? []) this.evalExpr(prop?.value, facts, depth + 1, visited)
    } else {
      for (const el of node.elements ?? []) this.evalExpr(el, facts, depth + 1, visited)
    }
    return info
  }

  /**
   * Evaluate an expression AST node and return taint, alias, constant, and compiled metadata.
   * @param rawNode - Expression AST node.
   * @param facts - Active facts.
   * @param depth - Recursion depth guard.
   * @param visited - Cycle guard set.
   * @returns {ExprInfo} Evaluated expression metadata.
   */
  private evalExpr(
    rawNode: AstNodeLike | undefined,
    facts: RedosFacts,
    depth: number,
    visited: Set<AstNodeLike>
  ): ExprInfo {
    const node = unwrapAwait(rawNode)
    if (!node || depth > MAX_AST_DEPTH) return emptyExprInfo()
    switch (node.type) {
      case NODE_LITERAL:
        return this.evalLiteral(node)
      case NODE_OBJ:
      case NODE_TUPLE:
        return this.evalCollectionLiteral(node, facts, depth, visited)
      case NODE_IDENT:
        return this.evalIdent(node, facts)
      case NODE_MEMBER:
        return this.evalMember(node, facts, depth + 1, visited)
      case NODE_BINARY:
        return this.evalBinary(node, facts, depth + 1, visited)
      case NODE_UNARY:
        return this.evalUnary(node, facts, depth + 1, visited)
      case NODE_CONDITIONAL:
        return this.evalConditional(node, facts, depth + 1, visited)
      case NODE_CALL:
        return this.evalCall(node, facts, depth + 1, visited)
      default:
        return emptyExprInfo()
    }
  }

  /**
   * Evaluate a literal node.
   * @param node - `Literal` AST node.
   * @returns {ExprInfo} Constant literal info.
   */
  private evalLiteral(node: AstNodeLike): ExprInfo {
    const info = emptyExprInfo()
    const str = getStringLiteral(node)
    if (str !== undefined) {
      const entry: ConstStrInfo = { value: str, node, hasEscape: false }
      info.constStrs.set(str, entry)
      info.templateStrs.set(str, entry)
      return info
    }
    const num = getNumberLiteral(node)
    if (num !== undefined) info.constNum = num
    return info
  }

  /**
   * Evaluate an identifier lookup against current facts.
   * @param node - `Identifier` AST node.
   * @param facts - Active facts.
   * @returns {ExprInfo} Variable metadata.
   */
  private evalIdent(node: AstNodeLike, facts: RedosFacts): ExprInfo {
    const info = emptyExprInfo()
    const { name } = node
    if (!name) return info
    if (facts.argvAliases.has(name)) {
      info.taint = { originNode: node, label: 'sys.argv' }
      info.argvAlias = true
      return info
    }
    info.taint = facts.taintedVars.get(name)
    info.escapedTaint = facts.escapedVars.has(name)
    const modSet = facts.moduleAliases.get(name)
    if (modSet) info.moduleAliases = new Set(modSet)
    const fnMap = facts.funcImports.get(name)
    if (fnMap) info.funcImports = new Map(fnMap)
    const flSet = facts.flagImports.get(name)
    if (flSet) info.flagImports = new Set(flSet)
    info.sysAlias = facts.sysAliases.has(name)
    const cs = facts.constStrings.get(name)
    if (cs) info.constStrs = new Map(cs)
    const ts = facts.templateStrings.get(name)
    if (ts) info.templateStrs = new Map(ts)
    info.constNum = facts.constNumbers.get(name)
    const coll = facts.constCollections.get(name)
    if (coll) {
      info.constCollection = {
        ids: new Set(coll.ids),
        immutable: coll.immutable,
        trusted: coll.trusted,
        values: new Set(coll.values),
      }
    }
    const comp = facts.compiledVars.get(name)
    if (comp) info.compiled = new Map(comp)
    info.lenUpperBound = facts.lenUpperBounds.get(name)
    info.isAllowlisted = facts.allowlisted.has(name)
    return info
  }

  /**
   * Resolve a direct member access on an identifier (`sys.argv`, `self.request`, `re.search`).
   * @param objName - Object identifier name.
   * @param propName - Property name.
   * @param node - `MemberAccess` node.
   * @param facts - Active facts.
   * @returns {ExprInfo | undefined} Resolved metadata if matched.
   */
  private resolveSpecialMember(
    objName: string,
    propName: string,
    node: AstNodeLike,
    facts: RedosFacts
  ): ExprInfo | undefined {
    const info = emptyExprInfo()
    if (facts.sysAliases.has(objName) && propName === 'argv') {
      info.taint = { originNode: node, label: 'sys.argv' }
      return info
    }
    if (this.currentCtx.inTornadoHandler && objName === 'self' && propName === 'request') {
      info.taint = { originNode: node, label: 'tornado.request' }
      return info
    }
    const modSet = facts.moduleAliases.get(objName)
    if (modSet && RE_ALL_FUNCS.has(propName)) {
      for (const mod of modSet) info.funcImports.set(`${mod}.${propName}`, { module: mod, fn: propName })
      return info
    }
    return undefined
  }

  /**
   * Evaluate member access and subscript chains (`re.search`, `request.args`, `sys.argv[1]`).
   * @param node - `MemberAccess` AST node.
   * @param facts - Active facts.
   * @param depth - Recursion depth.
   * @param visited - Cycle guard set.
   * @returns {ExprInfo} Propagated metadata.
   */
  private evalMember(node: AstNodeLike, facts: RedosFacts, depth: number, visited: Set<AstNodeLike>): ExprInfo {
    const propName = node.property?.name
    if (node.object?.type === NODE_IDENT && node.object.name && propName) {
      const special = this.resolveSpecialMember(node.object.name, propName, node, facts)
      if (special) return special
    }
    const info = emptyExprInfo()
    const objInfo = this.evalExpr(node.object, facts, depth + 1, visited)
    if (node.property && node.property.type !== NODE_IDENT) this.evalExpr(node.property, facts, depth + 1, visited)
    if (objInfo.taint) info.taint = objInfo.taint
    return info
  }

  /**
   * Evaluate binary expressions, preserving string concatenation, templates, and escape tracking.
   * @param node - `BinaryExpression` AST node.
   * @param facts - Active facts.
   * @param depth - Recursion depth.
   * @param visited - Cycle guard set.
   * @returns {ExprInfo} Combined metadata.
   */
  private evalBinary(node: AstNodeLike, facts: RedosFacts, depth: number, visited: Set<AstNodeLike>): ExprInfo {
    const left = this.evalExpr(node.left, facts, depth + 1, visited)
    const right = this.evalExpr(node.right, facts, depth + 1, visited)
    const info = emptyExprInfo()
    if (node.operator === '+') {
      info.taint = left.taint ?? right.taint
      info.escapedTaint = left.escapedTaint || right.escapedTaint
      this.combineStringMap(left.constStrs, right.constStrs, node, info.constStrs)
      this.combineStringMap(left.templateStrs, right.templateStrs, node, info.templateStrs)
      return info
    }
    if (node.operator === '%') {
      info.taint = left.taint ?? right.taint
      info.escapedTaint = left.escapedTaint || right.escapedTaint
    }
    return info
  }

  /**
   * Combine two candidate string maps via Cartesian concatenation (capped for safety).
   * @param left - Left candidates.
   * @param right - Right candidates.
   * @param node - Concat AST node.
   * @param out - Output map.
   * @returns {void}
   */
  private combineStringMap(
    left: Map<string, ConstStrInfo>,
    right: Map<string, ConstStrInfo>,
    node: AstNodeLike,
    out: Map<string, ConstStrInfo>
  ): void {
    if (left.size === 0 || right.size === 0) return
    let count = 0
    for (const l of left.values()) {
      for (const r of right.values()) {
        if (++count > 16) return
        addStrCandidate(out, {
          value: l.value + r.value,
          node: l.node ?? r.node ?? node,
          hasEscape: l.hasEscape || r.hasEscape,
        })
      }
    }
  }

  /**
   * Evaluate unary expressions (numeric negation for `-1`).
   * @param node - `UnaryExpression` AST node.
   * @param facts - Active facts.
   * @param depth - Recursion depth.
   * @param visited - Cycle guard set.
   * @returns {ExprInfo} Evaluated info.
   */
  private evalUnary(node: AstNodeLike, facts: RedosFacts, depth: number, visited: Set<AstNodeLike>): ExprInfo {
    const inner = this.evalExpr(node.argument, facts, depth + 1, visited)
    if (node.operator === '-' && inner.constNum !== undefined) {
      const info = emptyExprInfo()
      info.constNum = -inner.constNum
      return info
    }
    return emptyExprInfo()
  }

  /**
   * Merge two `ExprInfo` branch results (for ternary `ConditionalExpression`).
   * @param cons - Consequent branch metadata.
   * @param alt - Alternate branch metadata.
   * @returns {ExprInfo} Combined metadata.
   */
  private mergeBranchExprInfo(cons: ExprInfo, alt: ExprInfo): ExprInfo {
    const info = emptyExprInfo()
    info.taint = cons.taint ?? alt.taint
    info.escapedTaint = cons.escapedTaint || alt.escapedTaint
    info.moduleAliases = unionSet(cons.moduleAliases, alt.moduleAliases)
    info.flagImports = unionSet(cons.flagImports, alt.flagImports)
    for (const src of [cons, alt]) {
      src.funcImports.forEach((v, k) => info.funcImports.set(k, v))
      src.constStrs.forEach((v, k) => info.constStrs.set(k, v))
      src.templateStrs.forEach((v, k) => info.templateStrs.set(k, v))
      src.compiled.forEach((v, k) => info.compiled.set(k, v))
    }
    const mergedColl = mergeCollectionEntries(cons.constCollection, alt.constCollection)
    if (mergedColl) info.constCollection = mergedColl
    if (cons.lenUpperBound !== undefined && alt.lenUpperBound !== undefined) {
      info.lenUpperBound = Math.max(cons.lenUpperBound, alt.lenUpperBound)
    }
    info.isAllowlisted = cons.isAllowlisted && alt.isAllowlisted
    return info
  }

  /**
   * Evaluate conditional (`a if cond else b`) expressions, preserving all reachable candidates.
   * @param node - `ConditionalExpression` AST node.
   * @param facts - Active facts.
   * @param depth - Recursion depth.
   * @param visited - Cycle guard set.
   * @returns {ExprInfo} Merged branch info.
   */
  private evalConditional(node: AstNodeLike, facts: RedosFacts, depth: number, visited: Set<AstNodeLike>): ExprInfo {
    this.evalExpr(node.test, facts, depth + 1, visited)
    const consNode = Array.isArray(node.consequent) ? node.consequent[0] : node.consequent
    const altRaw = node.alternative ?? node.alternate
    const altNode = Array.isArray(altRaw) ? altRaw[0] : altRaw
    return this.mergeBranchExprInfo(
      this.evalExpr(consNode, facts, depth + 1, visited),
      this.evalExpr(altNode, facts, depth + 1, visited)
    )
  }

  /**
   * Resolve BOTH module-alias and compiled-object regex call targets from a `MemberAccess` callee.
   * @param callee - `MemberAccess` callee node.
   * @param facts - Active facts.
   * @param depth - Recursion depth.
   * @param visited - Cycle guard set.
   * @returns {ResolvedReCall[]} Resolved targets across all reachable receiver candidates.
   */
  private resolveMemberReCalls(
    callee: AstNodeLike,
    facts: RedosFacts,
    depth: number,
    visited: Set<AstNodeLike>
  ): ResolvedReCall[] {
    const out: ResolvedReCall[] = []
    const methodName = callee.property?.name
    if (!methodName) return out
    const modSet =
      callee.object?.type === NODE_IDENT && callee.object.name ? facts.moduleAliases.get(callee.object.name) : undefined
    if (modSet && RE_ALL_FUNCS.has(methodName)) {
      for (const mod of modSet) out.push({ kind: 'module', module: mod, fn: methodName })
    }
    if (RE_EXEC_METHODS.has(methodName)) {
      const objInfo = this.evalExpr(callee.object, facts, depth + 1, visited)
      for (const comp of objInfo.compiled.values()) {
        out.push({ kind: 'compiled', module: comp.module, fn: methodName, compiled: comp })
      }
    }
    return out
  }

  /**
   * Resolve all reachable `re`/`regex` module or compiled pattern call targets.
   * @param node - `CallExpression` AST node.
   * @param facts - Active facts.
   * @param depth - Recursion depth.
   * @param visited - Cycle guard set.
   * @returns {ResolvedReCall[]} Resolved regex call targets.
   */
  private resolveReCalls(
    node: AstNodeLike,
    facts: RedosFacts,
    depth: number,
    visited: Set<AstNodeLike>
  ): ResolvedReCall[] {
    const { callee } = node
    if (callee?.type === NODE_IDENT && callee.name) {
      const impMap = facts.funcImports.get(callee.name)
      return impMap ? Array.from(impMap.values()).map((r) => ({ kind: 'module', module: r.module, fn: r.fn })) : []
    }
    if (callee?.type === NODE_MEMBER) return this.resolveMemberReCalls(callee, facts, depth, visited)
    return []
  }

  /**
   * Check whether a PyPI `regex` call (or its compiled pattern) has a finite positive timeout.
   * Explicit call-site non-positive timeout overrides compile-time timeout.
   * @param resolved - Resolved call target.
   * @param spec - Parameter spec table entry.
   * @param split - Split call args.
   * @param facts - Active facts.
   * @returns {boolean} True when execution is bounded by a finite positive timeout.
   */
  private hasSafeTimeout(
    resolved: ResolvedReCall,
    spec: CallParamSpec,
    split: SplitCallArgsResult,
    facts: RedosFacts
  ): boolean {
    if (resolved.module !== 'regex') return false
    const timeoutNode =
      split.keywords.get('timeout') ?? (spec.timeoutSlot !== undefined ? split.positional[spec.timeoutSlot] : undefined)
    const callStatus = classifyTimeoutArg(timeoutNode, facts)
    if (callStatus === 'safe') return true
    if (callStatus === 'unsafe') return false
    return Boolean(resolved.compiled?.compileTimeoutSafe)
  }

  /**
   * Check whether a call operates on a statically empty `pos >= endpos` slice.
   * @param spec - Parameter spec entry.
   * @param split - Split call args.
   * @param facts - Active facts.
   * @returns {boolean} True when slice is guaranteed empty.
   */
  private hasEmptyRegion(spec: CallParamSpec, split: SplitCallArgsResult, facts: RedosFacts): boolean {
    if (spec.posSlot === undefined || spec.endposSlot === undefined) return false
    const posNode = split.keywords.get('pos') ?? split.positional[spec.posSlot]
    const endNode = split.keywords.get('endpos') ?? split.positional[spec.endposSlot]
    if (!posNode || !endNode) return false
    const posVal = resolveConstNumber(posNode, facts)
    const endVal = resolveConstNumber(endNode, facts)
    return posVal !== undefined && endVal !== undefined && posVal >= 0 && endVal >= 0 && posVal >= endVal
  }

  /**
   * Invalidate a mutable collection and all its aliases when mutated via method call.
   * @param node - `CallExpression` node.
   * @param facts - Active facts.
   * @returns {void}
   */
  private invalidateMutatedCollection(node: AstNodeLike, facts: RedosFacts): void {
    const { callee } = node
    if (callee?.type !== NODE_MEMBER || !callee.property?.name) return
    if (!COLLECTION_MUTATION_METHODS.has(callee.property.name)) return
    if (callee.object?.type === NODE_IDENT && callee.object.name) {
      invalidateCollectionAliases(facts, callee.object.name)
    }
  }

  /**
   * Evaluate a `CallExpression`, checking ReDoS sinks, sources, escapes, mutations, and copies.
   * @param node - `CallExpression` AST node.
   * @param facts - Active facts.
   * @param depth - Recursion depth.
   * @param visited - Cycle guard set.
   * @returns {ExprInfo} Return-value metadata.
   */
  private evalCall(node: AstNodeLike, facts: RedosFacts, depth: number, visited: Set<AstNodeLike>): ExprInfo {
    const resolvedList = this.resolveReCalls(node, facts, depth + 1, visited)
    const split = splitCallArgs(node.arguments)
    const evaledPos = split.positional.map((a) => this.evalExpr(a, facts, depth + 1, visited))
    const evaledKw = new Map<string, ExprInfo>()
    for (const [k, v] of split.keywords.entries()) evaledKw.set(k, this.evalExpr(v, facts, depth + 1, visited))
    this.invalidateMutatedCollection(node, facts)
    if (resolvedList.length > 0) {
      return this.handleReCalls(node, resolvedList, split, evaledPos, evaledKw, facts)
    }
    return this.handleNonReCall(node, evaledPos, evaledKw, facts, depth + 1, visited)
  }

  /**
   * Process one or more resolved `re`/`regex` targets across all branch candidates.
   * @param node - Call AST node.
   * @param resolvedList - Resolved candidate calls.
   * @param split - Split call args.
   * @param evaledPos - Evaluated positional args.
   * @param evaledKw - Evaluated keyword args.
   * @param facts - Active facts.
   * @returns {ExprInfo} Merged return metadata.
   */
  private handleReCalls(
    node: AstNodeLike,
    resolvedList: ResolvedReCall[],
    split: SplitCallArgsResult,
    evaledPos: ExprInfo[],
    evaledKw: Map<string, ExprInfo>,
    facts: RedosFacts
  ): ExprInfo {
    const out = emptyExprInfo()
    for (const resolved of resolvedList) {
      const res = this.handleSingleReCall(node, resolved, split, evaledPos, evaledKw, facts)
      for (const [k, v] of res.compiled.entries()) out.compiled.set(k, v)
      for (const [k, v] of res.templateStrs.entries()) out.templateStrs.set(k, v)
      if (res.escapedTaint) out.escapedTaint = true
    }
    return out
  }

  /**
   * Process a single resolved `re`/`regex` call against its exact parameter table.
   * @param node - Call AST node.
   * @param resolved - Resolved regex API info.
   * @param split - Split call args.
   * @param evaledPos - Evaluated positional args.
   * @param evaledKw - Evaluated keyword args.
   * @param facts - Active facts.
   * @returns {ExprInfo} Return metadata.
   */
  private handleSingleReCall(
    node: AstNodeLike,
    resolved: ResolvedReCall,
    split: SplitCallArgsResult,
    evaledPos: ExprInfo[],
    evaledKw: Map<string, ExprInfo>,
    facts: RedosFacts
  ): ExprInfo {
    const spec = getCallSpec(resolved)
    if (!spec || !isCallSignatureValid(split, spec)) return emptyExprInfo()
    if (resolved.kind === 'module' && resolved.fn === 'escape') {
      const info = emptyExprInfo()
      const arg0 = evaledPos[0] ?? evaledKw.get('pattern')
      info.escapedTaint = Boolean(arg0?.taint || arg0?.escapedTaint)
      info.templateStrs.set(ESCAPED_PLACEHOLDER, { value: ESCAPED_PLACEHOLDER, node, hasEscape: true })
      return info
    }
    const safeTimeout = this.hasSafeTimeout(resolved, spec, split, facts)
    const emptyRegion = this.hasEmptyRegion(spec, split, facts)
    if (resolved.kind === 'compiled' && resolved.compiled) {
      this.checkCompiledExec(node, resolved, evaledPos, evaledKw, safeTimeout || emptyRegion)
      return emptyExprInfo()
    }
    return this.handleModuleReExec(node, resolved, spec, split, evaledPos, evaledKw, safeTimeout || emptyRegion, facts)
  }

  /**
   * Check execution of a compiled pattern against tainted text under its actual execution mode.
   * @param node - Call AST node.
   * @param resolved - Resolved compiled call.
   * @param evaledPos - Evaluated positional args.
   * @param evaledKw - Evaluated keyword args.
   * @param suppressed - True when finite positive timeout or empty `pos >= endpos` applies.
   * @returns {void}
   */
  private checkCompiledExec(
    node: AstNodeLike,
    resolved: ResolvedReCall,
    evaledPos: ExprInfo[],
    evaledKw: Map<string, ExprInfo>,
    suppressed: boolean
  ): void {
    const { compiled } = resolved
    if (!compiled || suppressed) return
    const textSlot = RE_SUB_METHODS.has(resolved.fn) ? 1 : 0
    const textInfo = evaledKw.get('string') ?? evaledPos[textSlot]
    if (!textInfo?.taint) return
    if (textInfo.lenUpperBound !== undefined && textInfo.lenUpperBound <= MAX_SAFE_EVIL_SUBJECT_LEN) return
    if (!compiled.patternStr) return
    const res = analyzeRegexPattern(compiled.patternStr, {
      ...compiled.flags,
      executionMode: resolved.fn as PatternExecutionMode,
    })
    if (res.evil) {
      this.emitFinding(
        node,
        SINK_EVIL_PATTERN,
        `Evil regex (${res.detail}) executed on external input via ${resolved.module}.${resolved.fn}.`,
        compiled.patternNode
      )
    }
  }

  /**
   * Check a module-level `re.<fn>` / `regex.<fn>` call evaluating EVERY feasible candidate
   * representation independently (compiled, dynamic taint, and constant/template strings).
   * @param node - Call AST node.
   * @param resolved - Resolved module call.
   * @param spec - Parameter spec table entry.
   * @param split - Split call args.
   * @param evaledPos - Evaluated positional args.
   * @param evaledKw - Evaluated keyword args.
   * @param suppressed - True when finite positive timeout or empty `pos >= endpos` applies.
   * @param facts - Active facts.
   * @returns {ExprInfo} Return metadata (`compiled` populated for `compile`).
   */
  private handleModuleReExec(
    node: AstNodeLike,
    resolved: ResolvedReCall,
    spec: CallParamSpec,
    split: SplitCallArgsResult,
    evaledPos: ExprInfo[],
    evaledKw: Map<string, ExprInfo>,
    suppressed: boolean,
    facts: RedosFacts
  ): ExprInfo {
    const patInfo = evaledKw.get('pattern') ?? evaledPos[0]
    const flagSlot = spec.params.indexOf('flags')
    const flagNode = split.keywords.get('flags') ?? (flagSlot >= 0 ? split.positional[flagSlot] : undefined)
    const flags = resolveRegexFlags(flagNode, facts)
    const mode = resolved.fn as PatternExecutionMode

    if (
      patInfo &&
      patInfo.compiled.size > 0 &&
      resolved.fn !== 'compile' &&
      !isDefinitelyNonZeroFlag(flagNode, facts)
    ) {
      this.checkCompiledPassedToModule(node, resolved, patInfo.compiled, evaledPos, evaledKw, suppressed, split, facts)
    }
    this.checkDynamicPatternSink(node, resolved, patInfo, suppressed)
    if (resolved.fn === 'compile') {
      const timeoutNode =
        split.keywords.get('timeout') ??
        (spec.timeoutSlot !== undefined ? split.positional[spec.timeoutSlot] : undefined)
      const compileTimeoutSafe = resolved.module === 'regex' && classifyTimeoutArg(timeoutNode, facts) === 'safe'
      const forwardCompiled = !isDefinitelyNonZeroFlag(flagNode, facts)
      return this.buildCompileReturn(node, resolved, patInfo, flags, compileTimeoutSafe, forwardCompiled)
    }
    this.checkModuleEvilExec(node, resolved, mode, flags, patInfo, evaledPos, evaledKw, suppressed)
    return emptyExprInfo()
  }

  /**
   * Build `ExprInfo` holding `CompiledInfo` candidates produced by `re.compile`/`regex.compile`.
   * @param node - Call AST node.
   * @param resolved - Resolved compile call.
   * @param patInfo - Evaluated pattern arg.
   * @param flags - Resolved regex compile flags.
   * @param compileTimeoutSafe - True when PyPI `regex.compile` supplied a finite positive `timeout=`.
   * @param forwardCompiled - True when flags allow forwarding an already-compiled pattern object.
   * @returns {ExprInfo} Populated metadata.
   */
  private buildCompileReturn(
    node: AstNodeLike,
    resolved: ResolvedReCall,
    patInfo: ExprInfo | undefined,
    flags: PatternAnalyzeOptions,
    compileTimeoutSafe: boolean,
    forwardCompiled: boolean
  ): ExprInfo {
    const out = emptyExprInfo()
    if (forwardCompiled && patInfo && patInfo.compiled.size > 0) {
      for (const existing of patInfo.compiled.values()) {
        const forwarded: CompiledInfo = {
          ...existing,
          compileTimeoutSafe: existing.compileTimeoutSafe,
        }
        out.compiled.set(compiledKey(forwarded), forwarded)
      }
    }
    const candidates = patInfo && patInfo.templateStrs.size > 0 ? patInfo.templateStrs : patInfo?.constStrs
    if (candidates && candidates.size > 0) {
      for (const c of candidates.values()) {
        const info: CompiledInfo = {
          module: resolved.module,
          patternNode: c.node ?? node,
          patternStr: c.value,
          flags,
          isDynamic: false,
          compileTimeoutSafe,
        }
        out.compiled.set(compiledKey(info), info)
      }
    }
    if (patInfo?.taint) {
      const info: CompiledInfo = {
        module: resolved.module,
        patternNode: patInfo.taint.originNode,
        flags,
        isDynamic: true,
        taint: patInfo.taint,
        compileTimeoutSafe,
      }
      out.compiled.set(compiledKey(info), info)
    }
    return out
  }

  /**
   * Check `re.<fn>(compiled_pat, text)` for evil patterns under the outer call's execution mode.
   * @param node - Call AST node.
   * @param resolved - Resolved module call.
   * @param compiledMap - Candidate compiled patterns.
   * @param evaledPos - Evaluated positional args.
   * @param evaledKw - Evaluated keyword args.
   * @param suppressed - True when outer call timeout/empty-region suppresses.
   * @param split - Split call args.
   * @param facts - Active facts.
   * @returns {void}
   */
  private checkCompiledPassedToModule(
    node: AstNodeLike,
    resolved: ResolvedReCall,
    compiledMap: Map<string, CompiledInfo>,
    evaledPos: ExprInfo[],
    evaledKw: Map<string, ExprInfo>,
    suppressed: boolean,
    split: SplitCallArgsResult,
    facts: RedosFacts
  ): void {
    if (suppressed) return
    const textSlot = RE_SUB_METHODS.has(resolved.fn) ? 2 : 1
    const textInfo = evaledKw.get('string') ?? evaledPos[textSlot]
    if (!textInfo?.taint) return
    if (textInfo.lenUpperBound !== undefined && textInfo.lenUpperBound <= MAX_SAFE_EVIL_SUBJECT_LEN) return
    const callTimeoutStatus = classifyTimeoutArg(split.keywords.get('timeout'), facts)
    for (const comp of compiledMap.values()) {
      if (comp.compileTimeoutSafe && callTimeoutStatus !== 'unsafe') continue
      if (!comp.patternStr) continue
      const res = analyzeRegexPattern(comp.patternStr, {
        ...comp.flags,
        executionMode: resolved.fn as PatternExecutionMode,
      })
      if (res.evil) {
        this.emitFinding(
          node,
          SINK_EVIL_PATTERN,
          `Evil regex (${res.detail}) executed on external input via ${resolved.module}.${resolved.fn}.`,
          comp.patternNode
        )
      }
    }
  }

  /**
   * Emit `python.redos.dynamic_pattern` when tainted input flows into a regex pattern argument.
   * @param node - Call AST node.
   * @param resolved - Resolved module call.
   * @param patInfo - Evaluated pattern argument info.
   * @param suppressed - True when finite positive timeout or empty region applies.
   * @returns {void}
   */
  private checkDynamicPatternSink(
    node: AstNodeLike,
    resolved: ResolvedReCall,
    patInfo: ExprInfo | undefined,
    suppressed: boolean
  ): void {
    if (!patInfo?.taint || suppressed || patInfo.isAllowlisted) return
    this.emitFinding(
      node,
      SINK_DYNAMIC_PATTERN,
      `User-controlled pattern flows into ${resolved.module}.${resolved.fn} (ReDoS, CWE-1333).`,
      patInfo.taint.originNode
    )
  }

  /**
   * Emit `python.redos.evil_pattern` when any reachable constant/template pattern is evil.
   * @param node - Call AST node.
   * @param resolved - Resolved module call.
   * @param mode - Execution mode (`fullmatch`, `search`, etc.).
   * @param flags - Resolved regex flags.
   * @param patInfo - Pattern expression info.
   * @param evaledPos - Evaluated positional args.
   * @param evaledKw - Evaluated keyword args.
   * @param suppressed - True when finite positive timeout or empty region applies.
   * @returns {void}
   */
  private checkModuleEvilExec(
    node: AstNodeLike,
    resolved: ResolvedReCall,
    mode: PatternExecutionMode,
    flags: PatternAnalyzeOptions,
    patInfo: ExprInfo | undefined,
    evaledPos: ExprInfo[],
    evaledKw: Map<string, ExprInfo>,
    suppressed: boolean
  ): void {
    if (suppressed || !patInfo) return
    const textSlot = RE_SUB_METHODS.has(resolved.fn) ? 2 : 1
    const textInfo = evaledKw.get('string') ?? evaledPos[textSlot]
    if (!textInfo?.taint) return
    if (textInfo.lenUpperBound !== undefined && textInfo.lenUpperBound <= MAX_SAFE_EVIL_SUBJECT_LEN) return
    const candidates = patInfo.templateStrs.size > 0 ? patInfo.templateStrs : patInfo.constStrs
    for (const c of candidates.values()) {
      const res: { evil: boolean; detail?: string } = analyzeRegexPattern(c.value, { ...flags, executionMode: mode })
      if (res.evil) {
        this.emitFinding(
          node,
          SINK_EVIL_PATTERN,
          `Evil regex (${(res as EvilPatternFinding).detail}) executed on external input via ${resolved.module}.${resolved.fn}.`,
          c.node ?? node
        )
      }
    }
  }

  /**
   * Handle non-regex calls: unshadowed builtins (`input`, `str`, `bytes`, collection copy ctors) and methods.
   * @param node - Call AST node.
   * @param evaledPos - Evaluated positional args.
   * @param evaledKw - Evaluated keyword args.
   * @param facts - Active facts.
   * @param depth - Recursion depth.
   * @param visited - Cycle guard set.
   * @returns {ExprInfo} Propagated expression info.
   */
  private handleNonReCall(
    node: AstNodeLike,
    evaledPos: ExprInfo[],
    evaledKw: Map<string, ExprInfo>,
    facts: RedosFacts,
    depth: number,
    visited: Set<AstNodeLike>
  ): ExprInfo {
    const info = emptyExprInfo()
    const { callee } = node
    if (callee?.type === NODE_IDENT && callee.name && !facts.shadowedVars.has(callee.name)) {
      if (callee.name === 'input') {
        info.taint = { originNode: node, label: 'input()' }
        return info
      }
      if (callee.name === 'str' || callee.name === 'bytes') return evaledPos[0] ?? info
      if (COLLECTION_COPY_BUILTINS.has(callee.name) && evaledPos[0]?.constCollection) {
        info.constCollection = {
          ids: new Set([this.allocCollectionId()]),
          immutable: callee.name === 'frozenset',
          trusted: evaledPos[0].constCollection.trusted,
          values: new Set(evaledPos[0].constCollection.values),
        }
        return info
      }
    }
    if (callee?.type === NODE_MEMBER && callee.property?.name) {
      return this.handleMethodCall(node, callee, evaledPos, evaledKw, facts, depth, visited)
    }
    return info
  }

  /**
   * Propagate taint and template strings for `str.format(...)` calls.
   * @param node - Call AST node.
   * @param objInfo - Receiver object metadata.
   * @param evaledPos - Evaluated positional args.
   * @param evaledKw - Evaluated keyword args.
   * @returns {ExprInfo} Resulting expression info.
   */
  private evalFormatCall(
    node: AstNodeLike,
    objInfo: ExprInfo,
    evaledPos: ExprInfo[],
    evaledKw: Map<string, ExprInfo>
  ): ExprInfo {
    const info = emptyExprInfo()
    info.taint = firstTaint(evaledPos, evaledKw) ?? objInfo.taint
    info.escapedTaint = evaledPos.some((a) => a.escapedTaint)
    if (!info.taint && objInfo.constStrs.size > 0 && evaledPos.every((a) => a.templateStrs.size > 0)) {
      for (const c of objInfo.constStrs.values()) {
        addStrCandidate(info.templateStrs, {
          value: applySimpleFormat(c.value, evaledPos),
          node: c.node ?? node,
          hasEscape: true,
        })
      }
    }
    return info
  }

  /**
   * Handle method calls for Tornado taint sources, `.copy()`, `.get()`, `.format()`, and string passthroughs.
   * @param node - Call AST node.
   * @param callee - `MemberAccess` callee node.
   * @param evaledPos - Evaluated positional args.
   * @param evaledKw - Evaluated keyword args.
   * @param facts - Active facts.
   * @param depth - Recursion depth.
   * @param visited - Cycle guard set.
   * @returns {ExprInfo} Propagated expression info.
   */
  private handleMethodCall(
    node: AstNodeLike,
    callee: AstNodeLike,
    evaledPos: ExprInfo[],
    evaledKw: Map<string, ExprInfo>,
    facts: RedosFacts,
    depth: number,
    visited: Set<AstNodeLike>
  ): ExprInfo {
    const info = emptyExprInfo()
    const prop = callee.property?.name ?? ''
    const isTornadoSrc =
      this.currentCtx.inTornadoHandler &&
      callee.object?.type === NODE_IDENT &&
      callee.object.name === 'self' &&
      TORNADO_TAINT_METHODS.has(prop)
    if (isTornadoSrc) {
      info.taint = { originNode: node, label: `tornado.${prop}` }
      return info
    }
    const objInfo = this.evalExpr(callee.object, facts, depth + 1, visited)
    if (COLLECTION_COPY_METHODS.has(prop) && objInfo.constCollection) {
      info.constCollection = {
        ids: new Set([this.allocCollectionId()]),
        immutable: false,
        trusted: objInfo.constCollection.trusted,
        values: new Set(objInfo.constCollection.values),
      }
      return info
    }
    if (prop === 'get' && objInfo.taint) {
      info.taint = objInfo.taint
      return info
    }
    if (prop === 'format') return this.evalFormatCall(node, objInfo, evaledPos, evaledKw)
    if (STRING_PASSTHROUGH_METHODS.has(prop)) {
      info.taint = objInfo.taint
      info.escapedTaint = objInfo.escapedTaint
    }
    return info
  }
}

export = PythonRedosChecker
