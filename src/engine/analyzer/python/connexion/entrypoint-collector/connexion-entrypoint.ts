import * as path from 'path'
import {
  CONNEXION_IGNORED_PARAMS,
  CONNEXION_PARAM_SOURCE_ATTR,
  CONNEXION_REQUEST_SOURCE_ATTR,
  CONNEXION_ROUTE_DECORATORS,
  CONNEXION_ROUTE_METHODS,
  CONNEXION_TAINT_TAG,
  extractFlaskRouteParamNames,
  getConnexionAppApiMode,
  getConnexionResolverKind,
  getDottedReceiverPath,
  getParamName,
  isConnexionAppCanonical,
  isConnexionModuleName,
  isConnexionRequestCanonical,
  isValidCoordSpan,
  normalizeSourcePath,
  toRelativePosixPath,
} from '../../../../../checker/taint/python/connexion-util'
import type {
  ConnexionRequestApiMode,
  ConnexionSourceScopeEntry,
} from '../../../../../checker/taint/python/connexion-util'
import { extractOpenApiOperations, loadOpenApiSpecFile, resolveHandlerParamNames } from './openapi-spec-parser'
import type { OpenApiOperation } from './openapi-spec-parser'

type AstNode = Record<string, any>

export interface ConnexionEntryPointMeta {
  filePath: string
  functionName: string
  attribute: string
  funcLocStart: number
  funcLocEnd: number
  funcColStart: number
  funcColEnd: number
  funcReceiverType?: string
}

export interface ConnexionCollectionResult {
  connexionEntryPointArray: ConnexionEntryPointMeta[]
  connexionEntryPointSourceArray: ConnexionSourceScopeEntry[]
  connexionRoutes: string[]
}

interface ResolverBinding {
  kind: string
  moduleName?: string
  collectionEndpointName?: string
}

interface AppInstance {
  id: string
  apiMode: ConnexionRequestApiMode
  specDir?: string
  resolver?: ResolverBinding
  pythonicParams?: boolean
  originFile: string
}

interface FileSymbols {
  absPath: string
  relPath: string
  dirPath: string
  moduleName: string
  ast: AstNode
  funcs: Map<string, AstNode[]>
  classes: Map<string, AstNode[]>
}

interface ScopeFrame {
  parent: ScopeFrame | null
  isFunctionBoundary: boolean
  terminated: boolean
  imports: Map<string, string>
  shadowed: Set<string>
  appVars: Map<string, AppInstance[]>
  flaskAppAliases: Map<string, AppInstance[]>
  resolverVars: Map<string, ResolverBinding[]>
  stringVars: Map<string, string>
  boolVars: Map<string, boolean>
  hoistedFuncs: Map<string, AstNode[]>
  hoistedClasses: Map<string, AstNode[]>
}

interface ApiRegistration {
  app: AppInstance
  callerFile: FileSymbols
  specRef?: string
  inlineSpec?: Record<string, unknown>
  explicitSpecDir?: string
  resolverOverride?: ResolverBinding
  pythonicParamsOverride?: boolean
}

interface DirectRouteRegistration {
  file: FileSymbols
  funcNode: AstNode
  routePath: string
  apiMode: ConnexionRequestApiMode
  requestReceivers: Set<string>
  receiverType?: string
}

interface HandlerRecord {
  file: FileSymbols
  funcNode: AstNode
  funcName: string
  receiverType?: string
  routePath: string
  apiMode: ConnexionRequestApiMode
  paramNames: Set<string>
  requestReceivers: Set<string>
}

interface TryControlContext {
  throwFrames: ScopeFrame[]
  earlyExitFrames: ScopeFrame[]
}

interface CollectorState {
  baseDir: string
  filesByAbs: Map<string, FileSymbols>
  filesByModule: Map<string, FileSymbols>
  localTopModules: Set<string>
  apiRegs: ApiRegistration[]
  directRoutes: DirectRouteRegistration[]
  activeFactories: Set<string>
  returnedAppsStack: AppInstance[][]
  tryContextStack: TryControlContext[]
  suppressSideEffectsDepth: number
  nextAppId: number
}

const UNRESOLVED_SPEC_DIR = '\0UNRESOLVED_SPEC_DIR\0'
const MAX_WALK_DEPTH = 48
const MAX_RESOLVE_DEPTH = 12
const MAX_STMT_DEPTH = 32
const MAX_FACTORY_DEPTH = 8

/**
 * Checks whether an object is a Python AST node with a string `type`.
 * @param node Candidate value
 * @returns {boolean} True when node is an object with string type
 */
function isAstNode(node: unknown): node is AstNode {
  return Boolean(node && typeof node === 'object' && typeof (node as AstNode).type === 'string')
}

/**
 * Flattens a single statement array expanding nested `Sequence` nodes.
 * @param items Raw statement array
 * @param depth Current recursion depth
 * @param visited Ancestor container set preventing cycles
 * @param recurse Recursive flattener callback
 * @returns {AstNode[]} Flat statement list
 */
function flattenStmtItems(
  items: unknown[],
  depth: number,
  visited: Set<object>,
  recurse: (n: unknown, d: number, v: Set<object>) => AstNode[]
): AstNode[] {
  const out: AstNode[] = []
  for (const item of items) {
    if (item && typeof item === 'object' && visited.has(item)) continue
    if (isAstNode(item) && item.type === 'Sequence' && Array.isArray(item.expressions)) {
      out.push(...recurse(item.expressions, depth + 1, visited))
    } else if (isAstNode(item)) {
      out.push(item)
    }
  }
  return out
}

/**
 * Flattens a block, ScopedStatement, or statement array into a flat array of statements.
 * Expands uast4py `Sequence` nodes with depth and cycle guards.
 * @param node Candidate body node
 * @param depth Current recursion depth
 * @param visited Ancestor container set preventing cycles
 * @returns {AstNode[]} Flat statement list
 */
export function toStatementArray(node: unknown, depth: number = 0, visited: Set<object> = new Set()): AstNode[] {
  if (!node || depth > MAX_STMT_DEPTH || typeof node !== 'object' || visited.has(node)) return []
  visited.add(node)
  if (Array.isArray(node)) return flattenStmtItems(node, depth, visited, toStatementArray)
  if (!isAstNode(node)) return []
  if (Array.isArray(node.body)) return toStatementArray(node.body, depth + 1, visited)
  if (node.type === 'Sequence' && Array.isArray(node.expressions)) {
    return toStatementArray(node.expressions, depth + 1, visited)
  }
  return [node]
}

/**
 * Returns the literal string value of a string Literal AST node.
 * @param node Candidate AST node
 * @returns {string | null} Literal string value or null
 */
function extractLiteralString(node: unknown): string | null {
  if (!isAstNode(node)) return null
  return node.type === 'Literal' && typeof node.value === 'string' ? node.value : null
}

/**
 * Returns a literal boolean value from a Boolean/Literal/Identifier(`True`/`False`) node.
 * @param node Candidate AST node
 * @returns {boolean | null} Boolean value or null
 */
function extractLiteralBool(node: unknown): boolean | null {
  if (!isAstNode(node)) return null
  if (node.type === 'Literal' && typeof node.value === 'boolean') return node.value
  if (node.type === 'Identifier' && node.name === 'True') return true
  if (node.type === 'Identifier' && node.name === 'False') return false
  return null
}

/**
 * Converts a relative POSIX Python file path to a dotted Python module name.
 * @param relPath Relative POSIX path
 * @returns {string} Dotted Python module name
 */
function filePathToModuleName(relPath: string): string {
  let clean = normalizeSourcePath(relPath)
  if (clean.endsWith('/__init__.py')) clean = clean.slice(0, -'/__init__.py'.length)
  else if (clean === '__init__.py') return ''
  else if (clean.endsWith('.py')) clean = clean.slice(0, -'.py'.length)
  return clean.replace(/\//g, '.')
}

/**
 * Appends a named AST definition into a lookup map.
 * @param map Target definition map
 * @param name Symbol identifier name
 * @param node FunctionDefinition or ClassDefinition AST node
 * @returns {void}
 */
function appendDef(map: Map<string, AstNode[]>, name: string, node: AstNode): void {
  const existing = map.get(name)
  if (existing) existing.push(node)
  else map.set(name, [node])
}

/**
 * Indexes direct function and class definitions inside a statement array.
 * @param stmts Statement array belonging to one lexical scope
 * @param funcs Output function map
 * @param classes Output class map
 * @returns {void}
 */
function indexDirectDefs(stmts: AstNode[], funcs: Map<string, AstNode[]>, classes: Map<string, AstNode[]>): void {
  for (const stmt of stmts) {
    if (stmt.type === 'FunctionDefinition' && typeof stmt.id?.name === 'string') {
      appendDef(funcs, stmt.id.name, stmt)
    } else if (stmt.type === 'ClassDefinition' && typeof stmt.id?.name === 'string') {
      appendDef(classes, stmt.id.name, stmt)
    }
  }
}

/**
 * Collects top-level local module names so project-local `connexion.py` shadows external `connexion`.
 * @param relPaths Relative POSIX paths of all scanned Python files
 * @returns {Set<string>} Local top-level module/package names
 */
function collectLocalTopModules(relPaths: string[]): Set<string> {
  const names = new Set<string>()
  for (const rel of relPaths) {
    const first = normalizeSourcePath(rel).split('/').filter(Boolean)[0]
    if (first) names.add(first.endsWith('.py') ? first.slice(0, -3) : first)
  }
  return names
}

/**
 * Creates a fresh ScopeFrame optionally linked to a parent frame.
 * @param parent Parent lexical scope frame or null for module root
 * @param isFunctionBoundary True for function/class scopes
 * @returns {ScopeFrame} Initialized ScopeFrame
 */
function createScopeFrame(parent: ScopeFrame | null, isFunctionBoundary: boolean): ScopeFrame {
  return {
    parent,
    isFunctionBoundary,
    terminated: false,
    imports: new Map(),
    shadowed: new Set(),
    appVars: new Map(),
    flaskAppAliases: new Map(),
    resolverVars: new Map(),
    stringVars: new Map(),
    boolVars: new Map(),
    hoistedFuncs: new Map(),
    hoistedClasses: new Map(),
  }
}

/**
 * Clones a candidate list map so branch mutations stay isolated.
 * @param src Source map
 * @returns {Map<string, T[]>} Deep-copied candidate array map
 */
function cloneArrayMap<T>(src: Map<string, T[]>): Map<string, T[]> {
  const out = new Map<string, T[]>()
  for (const [k, list] of src.entries()) out.set(k, [...list])
  return out
}

/**
 * Clones a ScopeFrame's mutable maps so branch analysis never mutates sibling frames.
 * @param frame Source frame
 * @returns {ScopeFrame} Cloned frame sharing parent pointer
 */
function cloneScopeFrame(frame: ScopeFrame): ScopeFrame {
  return {
    parent: frame.parent,
    isFunctionBoundary: frame.isFunctionBoundary,
    terminated: frame.terminated,
    imports: new Map(frame.imports),
    shadowed: new Set(frame.shadowed),
    appVars: cloneArrayMap(frame.appVars),
    flaskAppAliases: cloneArrayMap(frame.flaskAppAliases),
    resolverVars: cloneArrayMap(frame.resolverVars),
    stringVars: new Map(frame.stringVars),
    boolVars: new Map(frame.boolVars),
    hoistedFuncs: cloneArrayMap(frame.hoistedFuncs),
    hoistedClasses: cloneArrayMap(frame.hoistedClasses),
  }
}

/**
 * Appends unique candidate items for one key from multiple source maps into `target`.
 * @param target Destination map mutated in place
 * @param key Map key
 * @param sources Source maps
 * @param keyOf Deduplication key extractor
 * @returns {void}
 */
function mergeArrayKey<T>(
  target: Map<string, T[]>,
  key: string,
  sources: Array<Map<string, T[]>>,
  keyOf: (v: T) => string
): void {
  const seen = new Set<string>()
  const merged: T[] = []
  for (const src of sources) {
    for (const item of src.get(key) ?? []) {
      const id = keyOf(item)
      if (!seen.has(id)) {
        seen.add(id)
        merged.push(item)
      }
    }
  }
  if (merged.length > 0) target.set(key, merged)
}

/**
 * Deduplicates candidate values by a caller-provided key function.
 * @param target Destination map mutated in place
 * @param sources Source maps to union
 * @param keyOf Key extractor for deduplication
 * @returns {void}
 */
function mergeArrayMaps<T>(target: Map<string, T[]>, sources: Array<Map<string, T[]>>, keyOf: (v: T) => string): void {
  const keys = new Set<string>()
  for (const src of sources) {
    for (const k of src.keys()) keys.add(k)
  }
  target.clear()
  for (const k of keys) mergeArrayKey(target, k, sources, keyOf)
}

/**
 * Merges consensus scalar entries that agree identically across all active branches.
 * @param target Destination scalar map
 * @param sources Active branch maps
 * @returns {void}
 */
function mergeConsensusMap<T>(target: Map<string, T>, sources: Array<Map<string, T>>): void {
  target.clear()
  if (sources.length === 0) return
  for (const [k, firstVal] of sources[0].entries()) {
    if (sources.every((s) => s.get(k) === firstVal)) target.set(k, firstVal)
  }
}

/**
 * Merges non-terminated branch frames into `target` in an order-independent manner.
 * Preserves candidates across branches and invalidates names shadowed in all branches without bindings.
 * @param target Target frame overwritten with merged state
 * @param branches Branch frames to merge
 * @returns {void}
 */
function mergeScopeFrames(target: ScopeFrame, branches: ScopeFrame[]): void {
  const live = branches.filter((b) => !b.terminated)
  if (live.length === 0) {
    target.terminated = true
    return
  }
  target.terminated = false
  mergeArrayMaps(
    target.appVars,
    live.map((b) => b.appVars),
    (a) => a.id
  )
  mergeArrayMaps(
    target.flaskAppAliases,
    live.map((b) => b.flaskAppAliases),
    (a) => a.id
  )
  mergeArrayMaps(
    target.resolverVars,
    live.map((b) => b.resolverVars),
    (r) => `${r.kind}:${r.moduleName ?? ''}:${r.collectionEndpointName ?? ''}`
  )
  mergeConsensusMap(
    target.imports,
    live.map((b) => b.imports)
  )
  mergeConsensusMap(
    target.stringVars,
    live.map((b) => b.stringVars)
  )
  mergeConsensusMap(
    target.boolVars,
    live.map((b) => b.boolVars)
  )
  const shadowedAll = new Set<string>()
  for (const name of live[0].shadowed) {
    if (live.every((b) => b.shadowed.has(name))) shadowedAll.add(name)
  }
  target.shadowed = shadowedAll
}

/**
 * Invalidates all local bindings for a reassigned or shadowed name in the current frame.
 * @param frame Current scope frame
 * @param name Rebound identifier name
 * @returns {void}
 */
function invalidateLocalName(frame: ScopeFrame, name: string): void {
  frame.imports.delete(name)
  frame.appVars.delete(name)
  frame.flaskAppAliases.delete(name)
  frame.resolverVars.delete(name)
  frame.stringVars.delete(name)
  frame.boolVars.delete(name)
  frame.shadowed.add(name)
}

/**
 * Looks up a trusted canonical import name through lexical scope frames, respecting shadowing.
 * @param frame Starting scope frame
 * @param name Local identifier name
 * @returns {string | null} Canonical external symbol path or null
 */
function lookupImport(frame: ScopeFrame, name: string): string | null {
  let cur: ScopeFrame | null = frame
  for (let depth = 0; cur && depth <= MAX_RESOLVE_DEPTH; depth++) {
    if (cur.imports.has(name)) return cur.imports.get(name) ?? null
    if (cur.shadowed.has(name)) return null
    if (cur.hoistedFuncs.has(name) || cur.hoistedClasses.has(name)) return null
    cur = cur.parent
  }
  return null
}

/**
 * Looks up a scalar value map across lexical scope frames while respecting shadowing.
 * @param frame Starting scope frame
 * @param name Identifier name
 * @param select Map selector on ScopeFrame
 * @returns {T | null} Matched value or null
 */
function lookupScalarMap<T>(frame: ScopeFrame, name: string, select: (f: ScopeFrame) => Map<string, T>): T | null {
  let cur: ScopeFrame | null = frame
  for (let depth = 0; cur && depth <= MAX_RESOLVE_DEPTH; depth++) {
    const map = select(cur)
    if (map.has(name)) return map.get(name) ?? null
    if (cur.shadowed.has(name)) return null
    cur = cur.parent
  }
  return null
}

/**
 * Looks up candidate arrays across lexical scope frames while respecting shadowing.
 * @param frame Starting scope frame
 * @param name Identifier name
 * @param select Map selector on ScopeFrame
 * @returns {T[]} Matching candidate array
 */
function lookupArrayMap<T>(frame: ScopeFrame, name: string, select: (f: ScopeFrame) => Map<string, T[]>): T[] {
  let cur: ScopeFrame | null = frame
  for (let depth = 0; cur && depth <= MAX_RESOLVE_DEPTH; depth++) {
    const list = select(cur).get(name)
    if (list && list.length > 0) return list
    if (cur.shadowed.has(name)) return []
    cur = cur.parent
  }
  return []
}

/**
 * Resolves an AST identifier or dotted MemberAccess to its canonical Connexion path if trusted.
 * @param node Candidate AST node
 * @param frame Active scope frame
 * @returns {string | null} Canonical `connexion.*` path or null
 */
function resolveCanonicalConnexionName(node: unknown, frame: ScopeFrame): string | null {
  const dotted = getDottedReceiverPath(node)
  if (!dotted) return null
  const parts = dotted.split('.')
  const head = lookupImport(frame, parts[0])
  if (!head) return null
  const full = parts.length === 1 ? head : `${head}.${parts.slice(1).join('.')}`
  return isConnexionModuleName(full) ? full : null
}

/**
 * Resolves an AST string expression using literal strings or tracked simple string variables.
 * @param node Candidate AST node
 * @param frame Active scope frame
 * @returns {string | null} Resolved static string or null
 */
function resolveStaticString(node: unknown, frame: ScopeFrame): string | null {
  const lit = extractLiteralString(node)
  if (lit !== null) return lit
  if (isAstNode(node) && node.type === 'Identifier' && typeof node.name === 'string') {
    return lookupScalarMap(frame, node.name, (f) => f.stringVars)
  }
  return null
}

/**
 * Resolves an AST boolean expression using literal booleans or tracked boolean variables.
 * @param node Candidate AST node
 * @param frame Active scope frame
 * @returns {boolean | null} Resolved static boolean or null
 */
function resolveStaticBool(node: unknown, frame: ScopeFrame): boolean | null {
  const lit = extractLiteralBool(node)
  if (lit !== null) return lit
  if (isAstNode(node) && node.type === 'Identifier' && typeof node.name === 'string') {
    return lookupScalarMap(frame, node.name, (f) => f.boolVars)
  }
  return null
}

/**
 * Extracts a positional or keyword argument expression from a CallExpression node.
 * Pass `posIndex = -1` for keyword-only parameters (e.g. `specification_dir=`).
 * @param callNode CallExpression AST node
 * @param posIndex Expected positional index or -1 for keyword-only
 * @param kwNames Allowed keyword argument names
 * @returns {AstNode | null} Matched argument expression or null
 */
function extractCallArg(callNode: AstNode, posIndex: number, kwNames: string[]): AstNode | null {
  const args: AstNode[] = Array.isArray(callNode.arguments) ? callNode.arguments : []
  let positionalSeen = 0
  for (const arg of args) {
    if (!isAstNode(arg)) continue
    if (arg.type === 'VariableDeclaration' && typeof arg.id?.name === 'string') {
      if (kwNames.includes(arg.id.name) && isAstNode(arg.init)) return arg.init
      continue
    }
    if (posIndex >= 0 && positionalSeen === posIndex) return arg
    positionalSeen++
  }
  return null
}

/**
 * Evaluates a uast4py `ObjectExpression` (either a Python dict or a sequential-index list literal).
 * @param node ObjectExpression AST node
 * @param frame Active scope frame
 * @param evalChild Recursive evaluator callback
 * @returns {unknown} Plain JS array or object
 */
function evalObjectExpression(
  node: AstNode,
  frame: ScopeFrame,
  evalChild: (child: unknown, f: ScopeFrame) => unknown
): unknown {
  const entries: AstNode[] = node.properties.filter(
    (p: unknown): p is AstNode => isAstNode(p) && p.type === 'ObjectProperty'
  )
  if (entries.length > 0 && entries.every((p, idx) => p.key?.type === 'Literal' && p.key.value === idx)) {
    return entries.map((p) => evalChild(p.value, frame))
  }
  const out: Record<string, unknown> = Object.create(null) as Record<string, unknown>
  for (const prop of entries) {
    const key = evalChild(prop.key, frame)
    if (typeof key === 'string') out[key] = evalChild(prop.value, frame)
  }
  return out
}

/**
 * Evaluates a simple `ObjectExpression` AST node (inline OpenAPI dict or uast4py list literal).
 * @param node Candidate AST node
 * @param frame Active scope frame
 * @param depth Current recursion depth
 * @returns {unknown} Plain JS value or undefined
 */
function evalStaticObject(node: unknown, frame: ScopeFrame, depth: number = 0): unknown {
  if (depth > 20 || !isAstNode(node)) return undefined
  if (node.type === 'Literal') return node.value
  if (node.type === 'Identifier') return resolveStaticString(node, frame) ?? undefined
  if (node.type === 'ArrayExpression' && Array.isArray(node.elements)) {
    return node.elements.map((el: unknown) => evalStaticObject(el, frame, depth + 1))
  }
  if (node.type !== 'ObjectExpression' || !Array.isArray(node.properties)) return undefined
  return evalObjectExpression(node, frame, (child, f) => evalStaticObject(child, f, depth + 1))
}

const TRUSTED_DIRNAME_CALLEES = new Set<string>(['os.path.dirname', 'posixpath.dirname', 'ntpath.dirname'])
const TRUSTED_ABSPATH_CALLEES = new Set<string>([
  'os.path.abspath',
  'os.path.realpath',
  'posixpath.abspath',
  'ntpath.abspath',
])

/**
 * Resolves a single argument segment inside `os.path.join(...)` or `pathlib.Path(...)`.
 * Only resolves trusted `os.path.dirname(__file__)` / `os.path.abspath(__file__)` / static strings.
 * @param arg Call argument AST node
 * @param frame Active scope frame
 * @param file Current file symbols
 * @param depth Current recursion depth
 * @returns {string | null} Resolved path segment or null when dynamic/untrusted
 */
function resolveJoinSegment(arg: AstNode, frame: ScopeFrame, file: FileSymbols, depth: number = 0): string | null {
  if (depth > MAX_RESOLVE_DEPTH) return null
  const str = resolveStaticString(arg, frame)
  if (str !== null) return str
  if (arg.type === 'Identifier' && arg.name === '__file__') return file.absPath
  if (arg.type !== 'CallExpression') return null
  const calleePath = getDottedReceiverPath(arg.callee)
  if (!calleePath) return null
  const inner = extractCallArg(arg, 0, [])
  if (!inner) return null
  if (TRUSTED_ABSPATH_CALLEES.has(calleePath)) {
    const resolved = resolveJoinSegment(inner, frame, file, depth + 1)
    return resolved !== null ? path.resolve(file.dirPath, resolved) : null
  }
  if (TRUSTED_DIRNAME_CALLEES.has(calleePath)) {
    const resolved = resolveJoinSegment(inner, frame, file, depth + 1)
    return resolved !== null ? path.dirname(path.resolve(file.dirPath, resolved)) : null
  }
  return null
}

/**
 * Resolves a directory expression used as `specification_dir` (string, multi-arg `Path(a, b, ...)`, `os.path.join(...)`).
 * Returns `UNRESOLVED_SPEC_DIR` when `specification_dir=` was explicitly passed but cannot be statically resolved.
 * @param node AST expression for `specification_dir`
 * @param frame Active scope frame
 * @param file Current file symbols
 * @returns {string | undefined} Resolved directory path, `UNRESOLVED_SPEC_DIR`, or undefined when omitted
 */
function resolveSpecDirExpr(node: AstNode | null, frame: ScopeFrame, file: FileSymbols): string | undefined {
  if (!node) return undefined
  const direct = resolveStaticString(node, frame)
  if (direct !== null) return path.resolve(file.dirPath, direct)
  if (node.type !== 'CallExpression') return UNRESOLVED_SPEC_DIR
  const calleePath = getDottedReceiverPath(node.callee)
  const isPathCtor = calleePath === 'Path' || calleePath === 'pathlib.Path'
  const isJoinCall = calleePath === 'os.path.join' || calleePath === 'posixpath.join' || calleePath === 'ntpath.join'
  if ((!isPathCtor && !isJoinCall) || !Array.isArray(node.arguments) || node.arguments.length === 0) {
    return UNRESOLVED_SPEC_DIR
  }
  const parts: string[] = []
  for (const arg of node.arguments) {
    if (!isAstNode(arg)) return UNRESOLVED_SPEC_DIR
    const seg = resolveJoinSegment(arg, frame, file)
    if (seg === null) return UNRESOLVED_SPEC_DIR
    parts.push(seg)
  }
  return path.resolve(file.dirPath, ...parts)
}

/**
 * Resolves a `Resolver(...)` call or variable reference to candidate ResolverBindings.
 * @param node AST expression passed as `resolver=`
 * @param frame Active scope frame
 * @returns {ResolverBinding[]} Candidate resolver bindings
 */
function resolveResolverExprs(node: AstNode | null, frame: ScopeFrame): ResolverBinding[] {
  if (!node) return []
  if (node.type === 'Identifier' && typeof node.name === 'string') {
    return lookupArrayMap(frame, node.name, (f) => f.resolverVars)
  }
  if (node.type !== 'CallExpression') return []
  const kind = getConnexionResolverKind(resolveCanonicalConnexionName(node.callee, frame))
  if (!kind) return []
  const moduleArg = extractCallArg(node, 0, ['root_path', 'default_module_name', 'function_name'])
  const moduleName = resolveStaticString(moduleArg, frame) ?? undefined
  const collectionArg = extractCallArg(node, -1, ['collection_endpoint_name'])
  const collectionEndpointName = resolveStaticString(collectionArg, frame) ?? undefined
  return [{ kind, moduleName, collectionEndpointName }]
}

/**
 * Checks whether a class inherits directly from a trusted Connexion app class.
 * Returns the implied API mode or null if not a Connexion subclass.
 * @param classNode ClassDefinition AST node
 * @param frame Active scope frame
 * @returns {ConnexionRequestApiMode | null} API mode when base is trusted Connexion app class
 */
function getConnexionSubclassApiMode(classNode: AstNode, frame: ScopeFrame): ConnexionRequestApiMode | null {
  const supers: AstNode[] = Array.isArray(classNode.supers) ? classNode.supers : []
  for (const base of supers) {
    const canonical = resolveCanonicalConnexionName(base, frame)
    if (isConnexionAppCanonical(canonical)) return getConnexionAppApiMode(canonical)
  }
  return null
}

/**
 * Handles a Python `import` or `from ... import ...` VariableDeclaration node.
 * Rejects project-local modules that shadow the external `connexion` package.
 * @param decl VariableDeclaration AST node containing ImportExpression init
 * @param frame Current scope frame
 * @param state Collector state
 * @returns {boolean} True when decl was an import statement
 */
function processImportDecl(decl: AstNode, frame: ScopeFrame, state: CollectorState): boolean {
  const { init } = decl
  if (!isAstNode(init) || init.type !== 'ImportExpression') return false
  const localName = typeof decl.id?.name === 'string' ? decl.id.name : null
  if (!localName) return true
  invalidateLocalName(frame, localName)
  const fromMod = extractLiteralString(init.from)
  const importedName =
    extractLiteralString(init.imported) ?? (isAstNode(init.imported) ? init.imported.name : undefined)
  if (typeof importedName !== 'string') return true
  const canonical = fromMod ? `${fromMod}.${importedName}` : importedName
  if (state.localTopModules.has(canonical.split('.')[0])) return true
  if (isConnexionModuleName(canonical)) frame.imports.set(localName, canonical)
  return true
}

/**
 * Resolves a receiver AST expression to candidate Connexion AppInstances with cycle/depth guards.
 * @param objNode Receiver expression
 * @param frame Active scope frame
 * @param depth Current recursion depth
 * @param visited Visited AST nodes set
 * @returns {AppInstance[]} Matched AppInstances
 */
function resolveReceiverApps(
  objNode: unknown,
  frame: ScopeFrame,
  depth: number = 0,
  visited: Set<object> = new Set()
): AppInstance[] {
  if (!isAstNode(objNode) || depth > MAX_RESOLVE_DEPTH || visited.has(objNode)) return []
  visited.add(objNode)
  if (objNode.type === 'Identifier' && typeof objNode.name === 'string') {
    const direct = lookupArrayMap(frame, objNode.name, (f) => f.appVars)
    if (direct.length > 0) return direct
    return lookupArrayMap(frame, objNode.name, (f) => f.flaskAppAliases)
  }
  if (objNode.type === 'MemberAccess' && objNode.property?.name === 'app') {
    return resolveReceiverApps(objNode.object, frame, depth + 1, visited)
  }
  return []
}

/**
 * Collects identifier aliases bound to `connexion.request` or `connexion` visible in `frame`.
 * @param frame Active scope frame
 * @returns {Set<string>} Trusted request proxy receiver paths
 */
function collectVisibleRequestReceivers(frame: ScopeFrame): Set<string> {
  const receivers = new Set<string>()
  const seen = new Set<string>()
  let cur: ScopeFrame | null = frame
  for (let depth = 0; cur && depth <= MAX_RESOLVE_DEPTH; depth++) {
    for (const [alias, canonical] of cur.imports.entries()) {
      if (seen.has(alias)) continue
      seen.add(alias)
      if (isConnexionRequestCanonical(canonical)) receivers.add(alias)
      else if (canonical === 'connexion') receivers.add(`${alias}.request`)
    }
    for (const sh of cur.shadowed) seen.add(sh)
    cur = cur.parent
  }
  return receivers
}

/**
 * Records an `app.add_api(...)` call for every candidate app and resolver bound at this site.
 * @param callNode CallExpression AST node
 * @param apps Candidate Connexion AppInstances
 * @param frame Active scope frame
 * @param file Current file symbols
 * @param state Collector state
 * @returns {void}
 */
function recordAddApiCall(
  callNode: AstNode,
  apps: AppInstance[],
  frame: ScopeFrame,
  file: FileSymbols,
  state: CollectorState
): void {
  if (state.suppressSideEffectsDepth > 0) return
  const specArg = extractCallArg(callNode, 0, ['specification'])
  if (!specArg) return
  const explicitSpecDir = resolveSpecDirExpr(extractCallArg(callNode, -1, ['specification_dir']), frame, file)
  const resolverNode = extractCallArg(callNode, -1, ['resolver'])
  const resolverCandidates = resolverNode ? resolveResolverExprs(resolverNode, frame) : []
  const pythonicParamsOverride =
    resolveStaticBool(extractCallArg(callNode, -1, ['pythonic_params']), frame) ?? undefined
  const specStr = resolveStaticString(specArg, frame)
  const inlineVal = specStr === null ? evalStaticObject(specArg, frame) : undefined
  const inlineSpec =
    inlineVal && typeof inlineVal === 'object' && !Array.isArray(inlineVal)
      ? (inlineVal as Record<string, unknown>)
      : undefined
  if (specStr === null && !inlineSpec) return
  for (const app of apps) {
    const resolvers = resolverCandidates.length > 0 ? resolverCandidates : [app.resolver]
    for (const resolverOverride of resolvers) {
      state.apiRegs.push({
        app,
        callerFile: file,
        specRef: specStr ?? undefined,
        inlineSpec,
        explicitSpecDir,
        resolverOverride,
        pythonicParamsOverride,
      })
    }
  }
}

/**
 * Records a direct `app.add_url_rule(...)` call bound to a Connexion app.
 * @param callNode CallExpression AST node
 * @param apps Candidate Connexion AppInstances
 * @param frame Active scope frame
 * @param file Current file symbols
 * @param state Collector state
 * @returns {void}
 */
function recordAddUrlRuleCall(
  callNode: AstNode,
  apps: AppInstance[],
  frame: ScopeFrame,
  file: FileSymbols,
  state: CollectorState
): void {
  if (state.suppressSideEffectsDepth > 0) return
  const routePath = resolveStaticString(extractCallArg(callNode, 0, ['rule']), frame) ?? ''
  const viewArg = extractCallArg(callNode, 2, ['view_func'])
  if (!viewArg || viewArg.type !== 'Identifier' || typeof viewArg.name !== 'string') return
  const funcs = lookupArrayMap(frame, viewArg.name, (f) => f.hoistedFuncs)
  const requestReceivers = collectVisibleRequestReceivers(frame)
  const apiMode = apps[0]?.apiMode ?? 'flask'
  for (const fn of funcs) {
    state.directRoutes.push({ file, funcNode: fn, routePath, apiMode, requestReceivers: new Set(requestReceivers) })
  }
}

/**
 * Inspects a single decorator call node and records a direct route when bound to a Connexion app.
 * @param dec Decorator CallExpression AST node
 * @param funcNode Decorated FunctionDefinition AST node
 * @param frame Enclosing scope frame
 * @param file Current file symbols
 * @param state Collector state
 * @returns {void}
 */
function registerRouteDecorator(
  dec: AstNode,
  funcNode: AstNode,
  frame: ScopeFrame,
  file: FileSymbols,
  state: CollectorState
): void {
  const { callee } = dec
  if (!isAstNode(callee) || callee.type !== 'MemberAccess') return
  const method = callee.property?.type === 'Identifier' ? callee.property.name : undefined
  if (!method || !CONNEXION_ROUTE_DECORATORS.has(method)) return
  const apps = resolveReceiverApps(callee.object, frame)
  if (apps.length === 0) return
  const routePath = resolveStaticString(extractCallArg(dec, 0, ['rule']), frame) ?? ''
  state.directRoutes.push({
    file,
    funcNode,
    routePath,
    apiMode: apps[0]?.apiMode ?? 'flask',
    requestReceivers: collectVisibleRequestReceivers(frame),
  })
}

/**
 * Checks decorators on a FunctionDefinition for `@app.route(...)` or `@app.app.route(...)`.
 * @param funcNode FunctionDefinition AST node
 * @param frame Enclosing scope frame
 * @param file Current file symbols
 * @param state Collector state
 * @returns {void}
 */
function processRouteDecorators(funcNode: AstNode, frame: ScopeFrame, file: FileSymbols, state: CollectorState): void {
  const decorators: AstNode[] = Array.isArray(funcNode._meta?.decorators) ? funcNode._meta.decorators : []
  for (const dec of decorators) {
    if (isAstNode(dec) && dec.type === 'CallExpression') registerRouteDecorator(dec, funcNode, frame, file, state)
  }
}

type WalkStmtsFn = (
  stmts: AstNode[],
  frame: ScopeFrame,
  file: FileSymbols,
  state: CollectorState,
  depth: number
) => void

type ProcessStmtFn = (
  stmt: AstNode,
  frame: ScopeFrame,
  file: FileSymbols,
  state: CollectorState,
  depth: number,
  walkFn: WalkStmtsFn
) => void

type ResolveAppInitFn = (
  initNode: AstNode | null,
  frame: ScopeFrame,
  file: FileSymbols,
  state: CollectorState,
  depth: number,
  walkFn: WalkStmtsFn
) => AppInstance[]

/**
 * Binds one resolved call argument expression onto a factory's parameter frame.
 * @param paramName Target parameter name
 * @param argExpr Argument expression AST node
 * @param callerFrame Caller scope frame
 * @param funcFrame Factory scope frame mutated in place
 * @param file Current file symbols
 * @param state Collector state
 * @param depth Current walk depth
 * @param walkFn Recursive statement walker
 * @param resolveInit Recursive app initializer resolver
 * @returns {void}
 */
function bindSingleFactoryArg(
  paramName: string,
  argExpr: AstNode,
  callerFrame: ScopeFrame,
  funcFrame: ScopeFrame,
  file: FileSymbols,
  state: CollectorState,
  depth: number,
  walkFn: WalkStmtsFn,
  resolveInit: ResolveAppInitFn
): void {
  const apps = resolveReceiverApps(argExpr, callerFrame)
  const strVal = resolveStaticString(argExpr, callerFrame)
  const boolVal = resolveStaticBool(argExpr, callerFrame)
  const resolvers = resolveResolverExprs(argExpr, callerFrame)
  if (apps.length > 0) {
    funcFrame.shadowed.delete(paramName)
    funcFrame.appVars.set(paramName, apps)
  } else if (strVal !== null) {
    funcFrame.shadowed.delete(paramName)
    funcFrame.stringVars.set(paramName, strVal)
  } else if (boolVal !== null) {
    funcFrame.shadowed.delete(paramName)
    funcFrame.boolVars.set(paramName, boolVal)
  } else if (resolvers.length > 0) {
    funcFrame.shadowed.delete(paramName)
    funcFrame.resolverVars.set(paramName, resolvers)
  } else {
    const created = resolveInit(argExpr, callerFrame, file, state, depth + 1, walkFn)
    if (created.length > 0) {
      funcFrame.shadowed.delete(paramName)
      funcFrame.appVars.set(paramName, created)
    }
  }
}

interface PositionalArgCounter {
  index: number
}

/**
 * Resolves the target parameter name and argument expression for one call argument.
 * @param arg Call argument AST node
 * @param params Target function parameter nodes
 * @param posCounter Mutable positional index counter
 * @returns {{ paramName: string | null; argExpr: AstNode | null }} Resolved pair
 */
function resolveCallArgPair(
  arg: AstNode,
  params: AstNode[],
  posCounter: PositionalArgCounter
): { paramName: string | null; argExpr: AstNode | null } {
  if (arg.type === 'VariableDeclaration' && typeof arg.id?.name === 'string' && isAstNode(arg.init)) {
    return { paramName: arg.id.name, argExpr: arg.init }
  }
  const param = posCounter.index < params.length ? params[posCounter.index] : null
  posCounter.index++
  return { paramName: param ? getParamName(param) : null, argExpr: arg }
}

/**
 * Binds forwarded positional and keyword call arguments onto a factory's parameter frame.
 * @param callNode CallExpression invoking the factory
 * @param funcNode Target FunctionDefinition AST node
 * @param callerFrame Caller scope frame
 * @param funcFrame Factory scope frame mutated in place
 * @param file Current file symbols
 * @param state Collector state
 * @param depth Current walk depth
 * @param walkFn Recursive statement walker
 * @param resolveInit Recursive app initializer resolver
 * @returns {void}
 */
function bindFactoryArguments(
  callNode: AstNode | null,
  funcNode: AstNode,
  callerFrame: ScopeFrame,
  funcFrame: ScopeFrame,
  file: FileSymbols,
  state: CollectorState,
  depth: number,
  walkFn: WalkStmtsFn,
  resolveInit: ResolveAppInitFn
): void {
  if (!callNode || !Array.isArray(callNode.arguments)) return
  const params: AstNode[] = Array.isArray(funcNode.parameters) ? funcNode.parameters : []
  const posCounter = { index: 0 }
  for (const arg of callNode.arguments) {
    if (!isAstNode(arg)) continue
    const { paramName, argExpr } = resolveCallArgPair(arg, params, posCounter)
    if (paramName && argExpr) {
      bindSingleFactoryArg(paramName, argExpr, callerFrame, funcFrame, file, state, depth, walkFn, resolveInit)
    }
  }
}

/**
 * Evaluates a called factory function body with forwarded arguments and collects ALL reachable returns.
 * Guards against direct and mutual recursion via `state.activeFactories`.
 * @param funcNode Factory FunctionDefinition AST node
 * @param callNode CallExpression invoking the factory
 * @param callerFrame Caller scope frame
 * @param file Current file symbols
 * @param state Collector state
 * @param depth Current call depth
 * @param walkFn Recursive statement walker
 * @param resolveInit Recursive app initializer resolver
 * @returns {AppInstance[]} Returned AppInstances from all reachable return statements
 */
function invokeFactoryFunction(
  funcNode: AstNode,
  callNode: AstNode | null,
  callerFrame: ScopeFrame,
  file: FileSymbols,
  state: CollectorState,
  depth: number,
  walkFn: WalkStmtsFn,
  resolveInit: ResolveAppInitFn
): AppInstance[] {
  const funcName = typeof funcNode.id?.name === 'string' ? funcNode.id.name : '<anon>'
  const factoryKey = `${file.absPath}::${funcName}`
  if (depth > MAX_FACTORY_DEPTH || state.activeFactories.has(factoryKey)) return []
  state.activeFactories.add(factoryKey)
  const collectedReturns: AppInstance[] = []
  const savedTryStack = state.tryContextStack
  state.tryContextStack = []
  state.returnedAppsStack.push(collectedReturns)
  try {
    const funcFrame = createScopeFrame(callerFrame, true)
    for (const p of Array.isArray(funcNode.parameters) ? funcNode.parameters : []) {
      const name = getParamName(p)
      if (name) invalidateLocalName(funcFrame, name)
    }
    bindFactoryArguments(callNode, funcNode, callerFrame, funcFrame, file, state, depth, walkFn, resolveInit)
    const bodyStmts = toStatementArray(funcNode.body)
    indexDirectDefs(bodyStmts, funcFrame.hoistedFuncs, funcFrame.hoistedClasses)
    walkFn(bodyStmts, funcFrame, file, state, depth + 1)
    const seen = new Set<string>()
    return collectedReturns.filter((a) => {
      if (seen.has(a.id)) return false
      seen.add(a.id)
      return true
    })
  } finally {
    state.returnedAppsStack.pop()
    state.tryContextStack = savedTryStack
    state.activeFactories.delete(factoryKey)
  }
}

/**
 * Checks whether a call targets a local Connexion app subclass and returns its API mode.
 * @param calleeName Local class identifier
 * @param frame Active scope frame
 * @returns {ConnexionRequestApiMode | null} Implied API mode or null
 */
function findSubclassApiMode(calleeName: string, frame: ScopeFrame): ConnexionRequestApiMode | null {
  for (const cls of lookupArrayMap(frame, calleeName, (f) => f.hoistedClasses)) {
    const mode = getConnexionSubclassApiMode(cls, frame)
    if (mode) return mode
  }
  return null
}

/**
 * Resolves an initializer expression to candidate Connexion AppInstances (direct constructor, subclass, or factory call).
 * @param initNode Initializer AST node
 * @param frame Active scope frame
 * @param file Current file symbols
 * @param state Collector state
 * @param depth Current walk depth
 * @param walkFn Recursive statement walker
 * @returns {AppInstance[]} Candidate AppInstances
 */
function resolveAppInitializers(
  initNode: AstNode | null,
  frame: ScopeFrame,
  file: FileSymbols,
  state: CollectorState,
  depth: number,
  walkFn: WalkStmtsFn
): AppInstance[] {
  if (!initNode) return []
  if (initNode.type === 'Identifier' && typeof initNode.name === 'string') {
    return lookupArrayMap(frame, initNode.name, (f) => f.appVars)
  }
  if (initNode.type !== 'CallExpression') return []
  const canonical = resolveCanonicalConnexionName(initNode.callee, frame)
  const calleeName = initNode.callee?.type === 'Identifier' ? initNode.callee.name : null
  let apiMode: ConnexionRequestApiMode | null = isConnexionAppCanonical(canonical)
    ? getConnexionAppApiMode(canonical)
    : null
  if (!apiMode && calleeName) apiMode = findSubclassApiMode(calleeName, frame)
  if (apiMode) {
    const specDir = resolveSpecDirExpr(extractCallArg(initNode, -1, ['specification_dir']), frame, file)
    const resolver = resolveResolverExprs(extractCallArg(initNode, -1, ['resolver']), frame)[0]
    const pythonicParams = resolveStaticBool(extractCallArg(initNode, -1, ['pythonic_params']), frame) ?? undefined
    return [{ id: `cx_app_${state.nextAppId++}`, apiMode, specDir, resolver, pythonicParams, originFile: file.absPath }]
  }
  if (!calleeName) return []
  const out: AppInstance[] = []
  for (const fn of lookupArrayMap(frame, calleeName, (f) => f.hoistedFuncs)) {
    out.push(...invokeFactoryFunction(fn, initNode, frame, file, state, depth + 1, walkFn, resolveAppInitializers))
  }
  return out
}

/**
 * Dispatches a MemberAccess call expression bound to a Connexion app receiver.
 * @param callNode CallExpression AST node
 * @param method Invoked method name
 * @param apps Candidate Connexion AppInstances
 * @param frame Active scope frame
 * @param file Current file symbols
 * @param state Collector state
 * @returns {void}
 */
function dispatchAppMethodCall(
  callNode: AstNode,
  method: string,
  apps: AppInstance[],
  frame: ScopeFrame,
  file: FileSymbols,
  state: CollectorState
): void {
  if (method === 'add_api') recordAddApiCall(callNode, apps, frame, file, state)
  else if (CONNEXION_ROUTE_METHODS.has(method)) recordAddUrlRuleCall(callNode, apps, frame, file, state)
}

/**
 * Checks a CallExpression for `app.add_api(...)`, `app.add_url_rule(...)`, or factory invocation.
 * @param callNode CallExpression AST node
 * @param frame Active scope frame
 * @param file Current file symbols
 * @param state Collector state
 * @param depth Current walk depth
 * @param walkFn Recursive statement walker
 * @returns {void}
 */
function processCallExpression(
  callNode: AstNode,
  frame: ScopeFrame,
  file: FileSymbols,
  state: CollectorState,
  depth: number,
  walkFn: WalkStmtsFn
): void {
  const { callee } = callNode
  if (isAstNode(callee) && callee.type === 'MemberAccess' && !callee.computed) {
    const method = callee.property?.type === 'Identifier' ? callee.property.name : undefined
    const apps = method ? resolveReceiverApps(callee.object, frame) : []
    if (method && apps.length > 0) dispatchAppMethodCall(callNode, method, apps, frame, file, state)
    return
  }
  if (isAstNode(callee) && callee.type === 'Identifier' && typeof callee.name === 'string') {
    for (const fn of lookupArrayMap(frame, callee.name, (f) => f.hoistedFuncs)) {
      invokeFactoryFunction(fn, callNode, frame, file, state, depth + 1, walkFn, resolveAppInitializers)
    }
  }
}

/**
 * Handles a `VariableDeclaration` or `AssignmentExpression` target binding.
 * Resolves RHS BEFORE invalidating LHS so self-rebinding (`app = app`) preserves identity.
 * Skips bare Python annotations (`init === null`).
 * @param targetName LHS identifier name
 * @param rhsNode RHS AST expression node
 * @param frame Active scope frame
 * @param file Current file symbols
 * @param state Collector state
 * @param depth Current walk depth
 * @param walkFn Recursive statement walker
 * @returns {void}
 */
function processBindingUpdate(
  targetName: string,
  rhsNode: AstNode | null,
  frame: ScopeFrame,
  file: FileSymbols,
  state: CollectorState,
  depth: number,
  walkFn: WalkStmtsFn
): void {
  if (!rhsNode || rhsNode.type === 'ThisExpression') return
  const strVal = resolveStaticString(rhsNode, frame)
  const boolVal = resolveStaticBool(rhsNode, frame)
  const resolvers = resolveResolverExprs(rhsNode, frame)
  const apps = resolveAppInitializers(rhsNode, frame, file, state, depth, walkFn)
  const flaskAliases =
    rhsNode.type === 'MemberAccess' && rhsNode.property?.name === 'app'
      ? resolveReceiverApps(rhsNode.object, frame)
      : []
  invalidateLocalName(frame, targetName)
  if (strVal !== null) frame.stringVars.set(targetName, strVal)
  else if (boolVal !== null) frame.boolVars.set(targetName, boolVal)
  else if (resolvers.length > 0) frame.resolverVars.set(targetName, resolvers)
  else if (apps.length > 0) frame.appVars.set(targetName, apps)
  else if (flaskAliases.length > 0) frame.flaskAppAliases.set(targetName, flaskAliases)
}

/**
 * Processes a `VariableDeclaration` or `AssignmentExpression` statement.
 * @param stmt Statement AST node
 * @param frame Active scope frame
 * @param file Current file symbols
 * @param state Collector state
 * @param depth Current walk depth
 * @param walkFn Recursive statement walker
 * @returns {void}
 */
function processDeclOrAssignStmt(
  stmt: AstNode,
  frame: ScopeFrame,
  file: FileSymbols,
  state: CollectorState,
  depth: number,
  walkFn: WalkStmtsFn
): void {
  if (stmt.type === 'VariableDeclaration') {
    if (processImportDecl(stmt, frame, state)) return
    const name = typeof stmt.id?.name === 'string' ? stmt.id.name : null
    if (name && stmt.init) processBindingUpdate(name, stmt.init, frame, file, state, depth, walkFn)
    else if (isAstNode(stmt.init) && stmt.init.type === 'CallExpression') {
      processCallExpression(stmt.init, frame, file, state, depth, walkFn)
    }
    return
  }
  if (stmt.left?.type === 'Identifier' && typeof stmt.left.name === 'string') {
    processBindingUpdate(stmt.left.name, stmt.right, frame, file, state, depth, walkFn)
  } else if (isAstNode(stmt.right) && stmt.right.type === 'CallExpression') {
    processCallExpression(stmt.right, frame, file, state, depth, walkFn)
  }
}

/**
 * Processes an `IfStatement` with order-independent branch frame merging.
 * @param stmt IfStatement AST node
 * @param frame Active scope frame
 * @param file Current file symbols
 * @param state Collector state
 * @param depth Current walk depth
 * @param walkFn Recursive statement walker
 * @returns {void}
 */
/**
 * Checks whether an expression AST subtree may raise at runtime (calls or attribute/subscript accesses).
 * @param node Candidate expression AST node
 * @param depth Current recursion depth
 * @returns {boolean} True when evaluating node may throw
 */
function exprMayThrow(node: unknown, depth: number = 0): boolean {
  if (!isAstNode(node) || depth > 16) return false
  if (node.type === 'CallExpression' || node.type === 'MemberAccess') return true
  if (Array.isArray(node.arguments) && node.arguments.some((a: unknown) => exprMayThrow(a, depth + 1))) return true
  if (exprMayThrow(node.left, depth + 1) || exprMayThrow(node.right, depth + 1)) return true
  return exprMayThrow(node.object, depth + 1) || exprMayThrow(node.callee, depth + 1)
}

/**
 * Records a throw snapshot onto the innermost enclosing `try` context if one exists.
 * @param frame Current scope frame
 * @param state Collector state
 * @returns {void}
 */
function pushThrowSnapshot(frame: ScopeFrame, state: CollectorState): void {
  const enclosingTry = state.tryContextStack[state.tryContextStack.length - 1]
  if (enclosingTry) enclosingTry.throwFrames.push(cloneScopeFrame(frame))
}

/**
 * Processes an `IfStatement` with order-independent branch frame merging.
 * Records a throw snapshot if the condition expression may raise inside a `try`.
 * @param stmt IfStatement AST node
 * @param frame Active scope frame
 * @param file Current file symbols
 * @param state Collector state
 * @param depth Current walk depth
 * @param walkFn Recursive statement walker
 * @returns {void}
 */
function processIfStmt(
  stmt: AstNode,
  frame: ScopeFrame,
  file: FileSymbols,
  state: CollectorState,
  depth: number,
  walkFn: WalkStmtsFn
): void {
  if (exprMayThrow(stmt.test)) pushThrowSnapshot(frame, state)
  const thenFrame = cloneScopeFrame(frame)
  walkFn(toStatementArray(stmt.consequent), thenFrame, file, state, depth + 1)
  const alt = stmt.alternative ?? stmt.alternate
  const elseFrame = cloneScopeFrame(frame)
  if (alt) walkFn(toStatementArray(alt), elseFrame, file, state, depth + 1)
  mergeScopeFrames(frame, [thenFrame, elseFrame])
}

/**
 * Processes a `WhileStatement` or `RangeStatement` allowing zero-iteration bypass.
 * Records a throw snapshot if the condition/iterable expression may raise inside a `try`.
 * @param stmt Loop AST node
 * @param frame Active scope frame
 * @param file Current file symbols
 * @param state Collector state
 * @param depth Current walk depth
 * @param walkFn Recursive statement walker
 * @returns {void}
 */
function processLoopStmt(
  stmt: AstNode,
  frame: ScopeFrame,
  file: FileSymbols,
  state: CollectorState,
  depth: number,
  walkFn: WalkStmtsFn
): void {
  if (exprMayThrow(stmt.test) || exprMayThrow(stmt.right) || exprMayThrow(stmt.init)) pushThrowSnapshot(frame, state)
  const bodyFrame = cloneScopeFrame(frame)
  walkFn(toStatementArray(stmt.body), bodyFrame, file, state, depth + 1)
  mergeScopeFrames(frame, [cloneScopeFrame(frame), bodyFrame])
}

/**
 * Checks whether a statement inside `try` is guaranteed not to raise an exception at runtime.
 * @param stmt Statement AST node
 * @returns {boolean} True for simple non-throwing literal assignments
 */
function isNonThrowingTryStmt(stmt: AstNode): boolean {
  if (
    stmt.type === 'Noop' ||
    stmt.type === 'EmptyStatement' ||
    stmt.type === 'BreakStatement' ||
    stmt.type === 'ContinueStatement'
  ) {
    return true
  }
  const expr = stmt.type === 'ExpressionStatement' ? stmt.expression : stmt
  if (expr?.type === 'AssignmentExpression' && expr.left?.type === 'Identifier') {
    return expr.right?.type === 'Literal'
  }
  if (expr?.type === 'VariableDeclaration' && expr.id?.type === 'Identifier') {
    return !expr.init || expr.init.type === 'Literal'
  }
  return false
}

/**
 * Checks whether a `CatchClause` handler is a catch-all (`except:`, `except Exception:`, `except BaseException:`).
 * @param handler CatchClause AST node
 * @returns {boolean} True when handler catches all standard exceptions
 */
function isCatchAllHandler(handler: AstNode): boolean {
  const params = Array.isArray(handler?.parameter) ? handler.parameter : []
  if (params.length === 0 || params.every((p) => p === null || p === undefined)) return true
  for (const p of params) {
    if (!isAstNode(p)) return true
    const idName = typeof p.varType?.id === 'string' ? p.varType.id : p.varType?.id?.name
    if (!idName || idName === 'Exception' || idName === 'BaseException') return true
  }
  return false
}

/**
 * Advances escaping throw frames and early-exit frames through `finally` with side effects suppressed
 * and forwards surviving exceptional/early-exit states (plus newly raised/exiting states from `finally`)
 * to `outerTry`. Never merges `normalBranches` into `outerTry.throwFrames`.
 * @param finalizerStmts Flattened finalizer statement array
 * @param baseFrame Pre-try base frame
 * @param escapingThrows Exceptional frames escaping this `try`/`except` block
 * @param earlyExitFrames Early return/raise frames escaping this `try`/`except` block
 * @param finTryCtx Local throw/early-exit snapshots collected directly inside `finally`
 * @param finTerminated True when `finally` unconditionally returns or raises
 * @param file Current file symbols
 * @param state Collector state
 * @param depth Current walk depth
 * @param walkFn Recursive statement walker
 * @returns {void}
 */
function forwardEscapingThrowsThroughFinally(
  finalizerStmts: AstNode[],
  baseFrame: ScopeFrame,
  escapingThrows: ScopeFrame[],
  earlyExitFrames: ScopeFrame[],
  finTryCtx: TryControlContext,
  finTerminated: boolean,
  file: FileSymbols,
  state: CollectorState,
  depth: number,
  walkFn: WalkStmtsFn
): void {
  const outerTry = state.tryContextStack[state.tryContextStack.length - 1]
  if (!outerTry) return
  if (finTryCtx.throwFrames.length > 0) outerTry.throwFrames.push(...finTryCtx.throwFrames)
  if (finTryCtx.earlyExitFrames.length > 0) outerTry.earlyExitFrames.push(...finTryCtx.earlyExitFrames)
  if (finTerminated) return
  const savedTryStack = state.tryContextStack
  state.tryContextStack = []
  state.suppressSideEffectsDepth++
  try {
    if (escapingThrows.length > 0) {
      const escFrame = cloneScopeFrame(baseFrame)
      mergeScopeFrames(escFrame, escapingThrows)
      walkFn(finalizerStmts, escFrame, file, state, depth + 1)
      if (!escFrame.terminated) outerTry.throwFrames.push(cloneScopeFrame(escFrame))
    }
    if (earlyExitFrames.length > 0) {
      const exitCopies = earlyExitFrames.map((f) => {
        const copy = cloneScopeFrame(f)
        copy.terminated = false
        return copy
      })
      const exitFrame = cloneScopeFrame(baseFrame)
      mergeScopeFrames(exitFrame, exitCopies)
      walkFn(finalizerStmts, exitFrame, file, state, depth + 1)
      if (!exitFrame.terminated) outerTry.earlyExitFrames.push(cloneScopeFrame(exitFrame))
    }
  } finally {
    state.suppressSideEffectsDepth--
    state.tryContextStack = savedTryStack
  }
}

/**
 * Runs a `TryStatement` finally block over ALL reachable incoming states (normal, throw, and early exits).
 * Merges `tryReturns` and `finReturns` into `parentBucket` WITHOUT clearing unrelated earlier factory returns.
 * Suppresses duplicate side effects on normal-continuation replay and forwards ONLY `escapingThrows`,
 * surviving `earlyExitFrames`, and newly raised/exiting states from `finally` outward.
 * @param finalizer Finalizer block node
 * @param frame Active scope frame updated with post-try continuation state
 * @param normalBranches Try + handler branch frames
 * @param allThrows All throw snapshots entering `finally`
 * @param escapingThrows Only uncaught throw snapshots escaping outward
 * @param earlyExitFrames Early return/raise frames
 * @param tryReturns Isolated return bucket collected from `try` and `except` bodies
 * @param file Current file symbols
 * @param state Collector state
 * @param depth Current walk depth
 * @param walkFn Recursive statement walker
 * @returns {void}
 */
function runTryFinalizer(
  finalizer: AstNode,
  frame: ScopeFrame,
  normalBranches: ScopeFrame[],
  allThrows: ScopeFrame[],
  escapingThrows: ScopeFrame[],
  earlyExitFrames: ScopeFrame[],
  tryReturns: AppInstance[],
  file: FileSymbols,
  state: CollectorState,
  depth: number,
  walkFn: WalkStmtsFn
): void {
  const finalizerStmts = toStatementArray(finalizer)
  const allIncoming = [...normalBranches, ...allThrows, ...earlyExitFrames].map((f) => {
    const copy = cloneScopeFrame(f)
    copy.terminated = false
    return copy
  })
  const finInput = cloneScopeFrame(frame)
  mergeScopeFrames(finInput, allIncoming)
  const parentBucket = state.returnedAppsStack[state.returnedAppsStack.length - 1]
  const finReturns: AppInstance[] = []
  const finTryCtx: TryControlContext = { throwFrames: [], earlyExitFrames: [] }
  const savedTryStack = state.tryContextStack
  state.tryContextStack = [finTryCtx]
  state.returnedAppsStack.push(finReturns)
  try {
    walkFn(finalizerStmts, finInput, file, state, depth + 1)
  } finally {
    state.returnedAppsStack.pop()
    state.tryContextStack = savedTryStack
  }
  if (parentBucket) {
    if (finInput.terminated) parentBucket.push(...finReturns)
    else parentBucket.push(...tryReturns, ...finReturns)
  }
  forwardEscapingThrowsThroughFinally(
    finalizerStmts,
    frame,
    escapingThrows,
    earlyExitFrames,
    finTryCtx,
    finInput.terminated,
    file,
    state,
    depth,
    walkFn
  )
  if (normalBranches.some((b) => !b.terminated) && !finInput.terminated) {
    mergeScopeFrames(frame, normalBranches)
    const savedStack2 = state.tryContextStack
    state.tryContextStack = []
    state.suppressSideEffectsDepth++
    try {
      walkFn(finalizerStmts, frame, file, state, depth + 1)
    } finally {
      state.suppressSideEffectsDepth--
      state.tryContextStack = savedStack2
    }
  } else {
    frame.terminated = true
  }
}

/**
 * Normalizes TryStatement exception handlers into an array.
 * @param stmt TryStatement AST node
 * @returns {AstNode[]} Exception handler nodes
 */
function collectTryHandlers(stmt: AstNode): AstNode[] {
  if (Array.isArray(stmt.handlers)) return stmt.handlers
  return stmt.handler ? [stmt.handler] : []
}

/**
 * Evaluates exception handlers for a `TryStatement` with handler-local throw and early-exit collectors
 * so exceptions and returns inside `except` enter the same-level `finally`.
 * @param stmt TryStatement AST node
 * @param baseFrame Pre-try frame
 * @param throwFrames Intermediate throw snapshots from `try`
 * @param normalBranches Output normal branch frames mutated in place
 * @param handlerThrowFrames Output throw snapshots raised inside `except`
 * @param earlyExitFrames Output early-exit frames mutated in place
 * @param file Current file symbols
 * @param state Collector state
 * @param depth Current walk depth
 * @param walkFn Recursive statement walker
 * @returns {void}
 */
function runTryHandlers(
  stmt: AstNode,
  baseFrame: ScopeFrame,
  throwFrames: ScopeFrame[],
  normalBranches: ScopeFrame[],
  handlerThrowFrames: ScopeFrame[],
  earlyExitFrames: ScopeFrame[],
  file: FileSymbols,
  state: CollectorState,
  depth: number,
  walkFn: WalkStmtsFn
): void {
  const handlers = collectTryHandlers(stmt)
  if (throwFrames.length === 0 || handlers.length === 0) return
  const handlerEntry = cloneScopeFrame(baseFrame)
  mergeScopeFrames(handlerEntry, throwFrames)
  for (const h of handlers) {
    const hFrame = cloneScopeFrame(handlerEntry)
    const hCtx: TryControlContext = { throwFrames: [], earlyExitFrames: [] }
    state.tryContextStack.push(hCtx)
    try {
      walkFn(toStatementArray(h?.body ?? h), hFrame, file, state, depth + 1)
    } finally {
      state.tryContextStack.pop()
    }
    normalBranches.push(hFrame)
    handlerThrowFrames.push(...hCtx.throwFrames)
    earlyExitFrames.push(...hCtx.earlyExitFrames)
  }
}

/**
 * Processes a `TryStatement` separating normal, exception, escaping-exception, early-exit, and isolated return states.
 * Note: local uast4py omits Python `try ... else:` blocks from TryStatement AST nodes.
 * @param stmt TryStatement AST node
 * @param frame Active scope frame
 * @param file Current file symbols
 * @param state Collector state
 * @param depth Current walk depth
 * @param walkFn Recursive statement walker
 * @param processFn Recursive single-statement processor
 * @returns {void}
 */
function processTryStmt(
  stmt: AstNode,
  frame: ScopeFrame,
  file: FileSymbols,
  state: CollectorState,
  depth: number,
  walkFn: WalkStmtsFn,
  processFn: ProcessStmtFn
): void {
  const tryFrame = cloneScopeFrame(frame)
  const tryCtx: TryControlContext = { throwFrames: [], earlyExitFrames: [] }
  const tryReturns: AppInstance[] = []
  state.returnedAppsStack.push(tryReturns)
  state.tryContextStack.push(tryCtx)
  try {
    for (const s of toStatementArray(stmt.block ?? stmt.body)) {
      if (tryFrame.terminated) break
      processFn(s, tryFrame, file, state, depth + 1, walkFn)
    }
  } finally {
    state.tryContextStack.pop()
  }
  const normalBranches: ScopeFrame[] = [tryFrame]
  const handlerThrowFrames: ScopeFrame[] = []
  try {
    runTryHandlers(
      stmt,
      frame,
      tryCtx.throwFrames,
      normalBranches,
      handlerThrowFrames,
      tryCtx.earlyExitFrames,
      file,
      state,
      depth,
      walkFn
    )
  } finally {
    state.returnedAppsStack.pop()
  }
  const allThrows = [...tryCtx.throwFrames, ...handlerThrowFrames]
  const hasCatchAll = collectTryHandlers(stmt).some(isCatchAllHandler)
  const escapingThrows = hasCatchAll ? handlerThrowFrames : allThrows
  if (stmt.finalizer && toStatementArray(stmt.finalizer).length > 0) {
    runTryFinalizer(
      stmt.finalizer,
      frame,
      normalBranches,
      allThrows,
      escapingThrows,
      tryCtx.earlyExitFrames,
      tryReturns,
      file,
      state,
      depth,
      walkFn
    )
    return
  }
  const parentBucket = state.returnedAppsStack[state.returnedAppsStack.length - 1]
  if (parentBucket) parentBucket.push(...tryReturns)
  const outerTry = state.tryContextStack[state.tryContextStack.length - 1]
  if (outerTry) {
    if (escapingThrows.length > 0) outerTry.throwFrames.push(...escapingThrows)
    if (tryCtx.earlyExitFrames.length > 0) outerTry.earlyExitFrames.push(...tryCtx.earlyExitFrames)
  }
  mergeScopeFrames(frame, normalBranches)
}

/**
 * Records returned AppInstances from a reachable `ReturnStatement` when inside a factory call.
 * @param stmt ReturnStatement AST node
 * @param frame Active scope frame
 * @param file Current file symbols
 * @param state Collector state
 * @param depth Current walk depth
 * @param walkFn Recursive statement walker
 * @returns {void}
 */
function recordFactoryReturn(
  stmt: AstNode,
  frame: ScopeFrame,
  file: FileSymbols,
  state: CollectorState,
  depth: number,
  walkFn: WalkStmtsFn
): void {
  const bucket = state.returnedAppsStack[state.returnedAppsStack.length - 1]
  if (!bucket || !isAstNode(stmt.argument)) return
  const direct = resolveReceiverApps(stmt.argument, frame)
  const created = direct.length > 0 ? direct : resolveAppInitializers(stmt.argument, frame, file, state, depth, walkFn)
  bucket.push(...created)
}

/**
 * Records intermediate throw snapshot onto the innermost enclosing try context when a statement may raise.
 * @param stmt Statement AST node
 * @param frame Active scope frame
 * @param state Collector state
 * @returns {void}
 */
function maybeRecordThrowSnapshot(stmt: AstNode, frame: ScopeFrame, state: CollectorState): void {
  const enclosingTry = state.tryContextStack[state.tryContextStack.length - 1]
  if (!enclosingTry) return
  if (stmt.type === 'ReturnStatement') {
    if (exprMayThrow(stmt.argument)) enclosingTry.throwFrames.push(cloneScopeFrame(frame))
    return
  }
  if (
    stmt.type === 'IfStatement' ||
    stmt.type === 'WhileStatement' ||
    stmt.type === 'RangeStatement' ||
    stmt.type === 'TryStatement'
  ) {
    return
  }
  if (!isNonThrowingTryStmt(stmt)) enclosingTry.throwFrames.push(cloneScopeFrame(frame))
}

/**
 * Records an early-exit snapshot onto the innermost enclosing try context on `return` or `raise`.
 * @param frame Active scope frame at exit statement
 * @param state Collector state
 * @returns {void}
 */
function recordEarlyExitSnapshot(frame: ScopeFrame, state: CollectorState): void {
  const enclosingTry = state.tryContextStack[state.tryContextStack.length - 1]
  if (enclosingTry) enclosingTry.earlyExitFrames.push(cloneScopeFrame(frame))
}

/**
 * Processes a single statement node and updates the active ScopeFrame.
 * @param stmt Statement AST node
 * @param frame Active scope frame
 * @param file Current file symbols
 * @param state Collector state
 * @param depth Current recursion depth
 * @param walkFn Recursive statement list walker
 * @returns {void}
 */
function processStatement(
  stmt: AstNode,
  frame: ScopeFrame,
  file: FileSymbols,
  state: CollectorState,
  depth: number,
  walkFn: WalkStmtsFn
): void {
  if (depth > MAX_WALK_DEPTH || frame.terminated) return
  maybeRecordThrowSnapshot(stmt, frame, state)
  if (stmt.type === 'ReturnStatement') {
    recordFactoryReturn(stmt, frame, file, state, depth, walkFn)
    recordEarlyExitSnapshot(frame, state)
    frame.terminated = true
    return
  }
  if (stmt.type === 'ThrowStatement') {
    frame.terminated = true
    return
  }
  if (stmt.type === 'VariableDeclaration' || stmt.type === 'AssignmentExpression') {
    processDeclOrAssignStmt(stmt, frame, file, state, depth, walkFn)
    return
  }
  if (stmt.type === 'ExpressionStatement' && isAstNode(stmt.expression) && stmt.expression.type === 'CallExpression') {
    processCallExpression(stmt.expression, frame, file, state, depth, walkFn)
    return
  }
  if (stmt.type === 'FunctionDefinition') {
    processRouteDecorators(stmt, frame, file, state)
    return
  }
  if (stmt.type === 'IfStatement') processIfStmt(stmt, frame, file, state, depth, walkFn)
  else if (stmt.type === 'WhileStatement' || stmt.type === 'RangeStatement') {
    processLoopStmt(stmt, frame, file, state, depth, walkFn)
  } else if (stmt.type === 'TryStatement') processTryStmt(stmt, frame, file, state, depth, walkFn, processStatement)
}

/**
 * Walks a sequential statement list within the given lexical ScopeFrame.
 * Stops after an unconditional `return` or `raise`.
 * @param stmts Flat statement array
 * @param frame Active scope frame
 * @param file Current file symbols
 * @param state Collector state
 * @param depth Current recursion depth
 * @returns {void}
 */
function walkStatements(
  stmts: AstNode[],
  frame: ScopeFrame,
  file: FileSymbols,
  state: CollectorState,
  depth: number
): void {
  for (const stmt of stmts) {
    if (frame.terminated) break
    processStatement(stmt, frame, file, state, depth, walkStatements)
  }
}

/**
 * Converts a REST path segment into a sanitized Python module/identifier segment (`-` -> `_`).
 * @param seg Raw URL path segment
 * @returns {string} Sanitized Python identifier segment
 */
function sanitizePathSegment(seg: string): string {
  return seg.replace(/-/g, '_')
}

/**
 * Converts a hyphenated/underscored REST resource segment to PascalCase for MethodView class lookup.
 * @param seg Raw static URL path segment
 * @returns {string} Camelized class name prefix (e.g. `book-items` -> `BookItems`)
 */
function camelizeSegment(seg: string): string {
  return seg
    .split(/[-_]+/)
    .filter((p) => p.length > 0)
    .map((p) => p.charAt(0).toUpperCase() + p.slice(1))
    .join('')
}

/**
 * Computes candidate targets when `operationId` is present.
 * `RelativeResolver` strictly prefixes `root_path`; `MethodResolver` / `MethodViewResolver`
 * delegate explicit `operationId` to ordinary dotted resolution.
 * @param op OpenAPI operation descriptor
 * @param resolver Optional resolver override
 * @returns {Array<{ moduleName: string; symbolName: string }>} Candidate targets
 */
function targetsFromOperationId(
  op: OpenApiOperation,
  resolver?: ResolverBinding
): Array<{ moduleName: string; symbolName: string }> {
  if (!op.operationId) return []
  if (resolver?.kind === 'relative' && resolver.moduleName) {
    const full = `${resolver.moduleName}.${op.operationId}`
    const dot = full.lastIndexOf('.')
    return dot > 0 ? [{ moduleName: full.slice(0, dot), symbolName: full.slice(dot + 1) }] : []
  }
  const lastDot = op.operationId.lastIndexOf('.')
  if (lastDot <= 0) return []
  return [{ moduleName: op.operationId.slice(0, lastDot), symbolName: op.operationId.slice(lastDot + 1) }]
}

/**
 * Computes auto-resolved target for `MethodResolver` or `MethodViewResolver`.
 * Applies `camelizeSegment(viewBase) + 'View'` to the final segment of an explicit controller override
 * (e.g. `views.catalog` -> `views.CatalogView`).
 * @param op OpenAPI operation descriptor
 * @param resolver Resolver binding
 * @param staticSegments Sanitized static URL path segments
 * @param isCollectionGet True for non-root collection GET operations
 * @returns {Array<{ moduleName: string; symbolName: string }>} Derived target candidates
 */
function targetsFromMethodResolver(
  op: OpenApiOperation,
  resolver: ResolverBinding,
  staticSegments: string[],
  isCollectionGet: boolean
): Array<{ moduleName: string; symbolName: string }> {
  const collectionName = resolver.collectionEndpointName || 'search'
  const methodName = resolver.kind === 'method' && isCollectionGet ? collectionName : op.httpMethod
  if (op.controller) {
    const dot = op.controller.lastIndexOf('.')
    if (dot <= 0) return []
    const modName = op.controller.slice(0, dot)
    const viewClass = `${camelizeSegment(op.controller.slice(dot + 1))}View`
    return [{ moduleName: modName, symbolName: `${viewClass}.${methodName}` }]
  }
  if (!resolver.moduleName || staticSegments.length === 0) return []
  const intermediate = staticSegments.slice(0, -1)
  const modName = intermediate.length > 0 ? `${resolver.moduleName}.${intermediate.join('.')}` : resolver.moduleName
  const className = `${camelizeSegment(staticSegments[staticSegments.length - 1])}View`
  return [{ moduleName: modName, symbolName: `${className}.${methodName}` }]
}

/**
 * Computes auto-resolved targets for `RestyResolver`, `MethodResolver`, or `MethodViewResolver`.
 * Root GET (`/`) maps to `get` (NOT `search`), matching upstream Connexion 2.14 / 3.1.
 * Explicit operation-level `x-openapi-router-controller` / `x-swagger-router-controller`
 * REPLACES the derived resource path.
 * @param op OpenAPI operation descriptor
 * @param resolver Resolver binding
 * @returns {Array<{ moduleName: string; symbolName: string }>} Derived target candidates
 */
function targetsFromAutoResolver(
  op: OpenApiOperation,
  resolver: ResolverBinding
): Array<{ moduleName: string; symbolName: string }> {
  const rawSegments = op.path.split('/').filter((s) => s.length > 0)
  const staticSegments = rawSegments.filter((s) => !s.startsWith('{')).map(sanitizePathSegment)
  const lastRaw = rawSegments[rawSegments.length - 1]
  const isItemEndpoint = Boolean(lastRaw && lastRaw.startsWith('{') && lastRaw.endsWith('}'))
  const isCollectionGet = op.httpMethod === 'get' && staticSegments.length > 0 && !isItemEndpoint
  if (resolver.kind !== 'resty') return targetsFromMethodResolver(op, resolver, staticSegments, isCollectionGet)
  const verb = isCollectionGet ? resolver.collectionEndpointName || 'search' : op.httpMethod
  if (op.controller) return [{ moduleName: op.controller, symbolName: verb }]
  if (!resolver.moduleName) return []
  const modName = staticSegments.length > 0 ? `${resolver.moduleName}.${staticSegments.join('.')}` : resolver.moduleName
  return [{ moduleName: modName, symbolName: verb }]
}

/**
 * Computes candidate `(moduleName, symbolName)` pairs for an OpenAPI operation using Connexion 2.14 / 3.1 resolver rules.
 * @param op OpenAPI operation descriptor
 * @param resolver Optional resolver override or app default
 * @returns {Array<{ moduleName: string; symbolName: string }>} Ordered candidate targets
 */
function computeOperationTargets(
  op: OpenApiOperation,
  resolver?: ResolverBinding
): Array<{ moduleName: string; symbolName: string }> {
  if (op.controller && op.operationId) return [{ moduleName: op.controller, symbolName: op.operationId }]
  if (op.operationId) return targetsFromOperationId(op, resolver)
  const isAuto = resolver?.kind === 'resty' || resolver?.kind === 'method' || resolver?.kind === 'method_view'
  return isAuto && resolver ? targetsFromAutoResolver(op, resolver) : []
}

/**
 * Finds matching methods on a class inside a resolved Python file.
 * @param file File symbols containing the class
 * @param clsName Target class name
 * @param methodName Target method name
 * @returns {Array<{ file: FileSymbols; funcNode: AstNode; receiverType: string }>} Matching method handlers
 */
function findClassMethods(
  file: FileSymbols,
  clsName: string,
  methodName: string
): Array<{ file: FileSymbols; funcNode: AstNode; receiverType: string }> {
  const results: Array<{ file: FileSymbols; funcNode: AstNode; receiverType: string }> = []
  for (const cls of file.classes.get(clsName) ?? []) {
    for (const m of toStatementArray(cls.body)) {
      if (m.type === 'FunctionDefinition' && m.id?.name === methodName) {
        results.push({ file, funcNode: m, receiverType: clsName })
      }
    }
  }
  return results
}

/**
 * Resolves a `(moduleName, symbolName)` pair to concrete Python FileSymbols and FunctionDefinition AST nodes.
 * Supports top-level functions and `ClassName.method_name` class-based view methods.
 * @param moduleName Dotted Python module path
 * @param symbolName Function name or `ClassName.method`
 * @param state Collector state
 * @returns {Array<{ file: FileSymbols; funcNode: AstNode; receiverType?: string }>} Matched handlers
 */
function resolvePythonTarget(
  moduleName: string,
  symbolName: string,
  state: CollectorState
): Array<{ file: FileSymbols; funcNode: AstNode; receiverType?: string }> {
  const file = state.filesByModule.get(moduleName)
  if (file) {
    const direct = (file.funcs.get(symbolName) ?? []).map((funcNode) => ({ file, funcNode }))
    if (direct.length > 0) return direct
    if (symbolName.includes('.')) {
      const [clsName, methodName] = symbolName.split('.')
      return findClassMethods(file, clsName, methodName)
    }
    return []
  }
  const dotIdx = symbolName.indexOf('.')
  if (dotIdx > 0) {
    return resolvePythonTarget(`${moduleName}.${symbolName.slice(0, dotIdx)}`, symbolName.slice(dotIdx + 1), state)
  }
  const lastDot = moduleName.lastIndexOf('.')
  if (lastDot <= 0) return []
  const parentFile = state.filesByModule.get(moduleName.slice(0, lastDot))
  return parentFile ? findClassMethods(parentFile, moduleName.slice(lastDot + 1), symbolName) : []
}

/**
 * Applies a top-level statement's effect on module-level request proxy tracking.
 * @param stmt Top-level statement AST node
 * @param modFrame Module scope frame
 * @param dummyState Minimal state carrying localTopModules
 * @returns {void}
 */
function applyTopLevelRequestStmt(stmt: AstNode, modFrame: ScopeFrame, dummyState: CollectorState): void {
  if (stmt.type === 'VariableDeclaration') {
    if (processImportDecl(stmt, modFrame, dummyState)) return
    const name = typeof stmt.id?.name === 'string' ? stmt.id.name : null
    if (name && stmt.init) invalidateLocalName(modFrame, name)
  } else if (stmt.type === 'AssignmentExpression' && stmt.left?.type === 'Identifier' && stmt.left.name) {
    invalidateLocalName(modFrame, stmt.left.name)
  }
}

/**
 * Collects module-level and handler-local trusted `connexion.request` receiver paths.
 * @param file Handler file symbols
 * @param funcNode Handler FunctionDefinition AST node
 * @param localTopModules Project-local top-level module names
 * @returns {Set<string>} Trusted request receiver paths
 */
function collectHandlerRequestReceivers(
  file: FileSymbols,
  funcNode: AstNode,
  localTopModules: Set<string>
): Set<string> {
  const dummyState: CollectorState = {
    baseDir: '',
    filesByAbs: new Map(),
    filesByModule: new Map(),
    localTopModules,
    apiRegs: [],
    directRoutes: [],
    activeFactories: new Set(),
    returnedAppsStack: [],
    tryContextStack: [],
    suppressSideEffectsDepth: 0,
    nextAppId: 1,
  }
  const modFrame = createScopeFrame(null, false)
  for (const stmt of toStatementArray(file.ast.body)) {
    applyTopLevelRequestStmt(stmt, modFrame, dummyState)
  }
  const receivers = collectVisibleRequestReceivers(modFrame)
  const localFrame = createScopeFrame(null, true)
  for (const stmt of toStatementArray(funcNode.body)) {
    if (stmt.type === 'VariableDeclaration' && isAstNode(stmt.init) && stmt.init.type === 'ImportExpression') {
      processImportDecl(stmt, localFrame, dummyState)
    }
  }
  for (const r of collectVisibleRequestReceivers(localFrame)) receivers.add(r)
  return receivers
}

/**
 * Registers or merges a resolved handler record keyed by file path and exact 4-coordinate span.
 * @param map Deduplication map of handlers
 * @param candidate Handler fields to register
 * @returns {void}
 */
function upsertHandlerRecord(map: Map<string, HandlerRecord>, candidate: HandlerRecord): void {
  const { loc } = candidate.funcNode
  const key = `${candidate.file.relPath}::${candidate.funcName}::${loc?.start?.line}:${loc?.start?.column}-${loc?.end?.line}:${loc?.end?.column}`
  const existing = map.get(key)
  if (!existing) {
    map.set(key, candidate)
    return
  }
  if (existing.apiMode !== candidate.apiMode) existing.apiMode = 'both'
  for (const p of candidate.paramNames) existing.paramNames.add(p)
  for (const r of candidate.requestReceivers) existing.requestReceivers.add(r)
}

/**
 * Computes matched tainted parameter names for a handler function given `pythonic_params`.
 * @param funcNode FunctionDefinition AST node
 * @param rawOpenApiParams Raw parameter names declared in OpenAPI (already excluding header/cookie)
 * @param pythonicParams True when `pythonic_params=True` is active
 * @returns {Set<string>} Handler parameter names to taint
 */
function matchOpenApiHandlerParams(
  funcNode: AstNode,
  rawOpenApiParams: string[],
  pythonicParams: boolean
): Set<string> {
  const allowed = new Set<string>()
  for (const raw of rawOpenApiParams) {
    for (const candidate of resolveHandlerParamNames(raw, pythonicParams)) allowed.add(candidate)
  }
  const matched = new Set<string>()
  for (const p of Array.isArray(funcNode.parameters) ? funcNode.parameters : []) {
    const name = getParamName(p)
    if (!name || CONNEXION_IGNORED_PARAMS.has(name)) continue
    if (allowed.has(name)) matched.add(name)
  }
  return matched
}

/**
 * Builds EntryPoint metadata and scoped source rules for all resolved Connexion handlers.
 * @param handlers Deduplicated handler record map
 * @returns {ConnexionCollectionResult} Collected entrypoints, scoped source rules, and route strings
 */
function buildCollectionResult(handlers: Map<string, HandlerRecord>): ConnexionCollectionResult {
  const entryPoints: ConnexionEntryPointMeta[] = []
  const sources: ConnexionSourceScopeEntry[] = []
  const routes: string[] = []
  for (const h of handlers.values()) {
    const { loc } = h.funcNode
    if (!isValidCoordSpan(loc?.start?.line, loc?.start?.column, loc?.end?.line, loc?.end?.column)) continue
    entryPoints.push({
      filePath: h.file.relPath,
      functionName: h.funcName,
      attribute: 'HTTP',
      funcLocStart: loc.start.line,
      funcLocEnd: loc.end.line,
      funcColStart: loc.start.column,
      funcColEnd: loc.end.column,
      funcReceiverType: h.receiverType,
    })
    if (h.routePath) routes.push(h.routePath)
    const baseRule = {
      introPoint: 4,
      kind: CONNEXION_TAINT_TAG,
      scopeFunc: h.funcName,
      scopeFile: h.file.relPath,
      locStart: loc.start.line,
      locEnd: loc.end.line,
      locColumnStart: loc.start.column,
      locColumnEnd: loc.end.column,
    }
    for (const paramName of h.paramNames) {
      sources.push({ ...baseRule, path: paramName, attribute: CONNEXION_PARAM_SOURCE_ATTR })
    }
    for (const reqRec of h.requestReceivers) {
      sources.push({ ...baseRule, path: reqRec, apiMode: h.apiMode, attribute: CONNEXION_REQUEST_SOURCE_ATTR })
    }
  }
  return { connexionEntryPointArray: entryPoints, connexionEntryPointSourceArray: sources, connexionRoutes: routes }
}

/**
 * Loads OpenAPI operations for one `add_api()` registration.
 * Does NOT fall back to caller dir or project root when an explicit `specification_dir` was configured.
 * @param reg ApiRegistration record
 * @param state Collector state
 * @returns {OpenApiOperation[]} Parsed OpenAPI operations
 */
function loadRegistrationOperations(reg: ApiRegistration, state: CollectorState): OpenApiOperation[] {
  if (reg.inlineSpec) return extractOpenApiOperations(reg.inlineSpec)
  if (!reg.specRef) return []
  const explicitDir = reg.explicitSpecDir ?? reg.app.specDir
  if (explicitDir === UNRESOLVED_SPEC_DIR) return []
  const searchDirs = explicitDir ? [explicitDir] : [reg.callerFile.dirPath, state.baseDir]
  return loadOpenApiSpecFile(reg.specRef, searchDirs, state.baseDir) ?? []
}

/**
 * Registers all Python handler targets matching one OpenAPI operation.
 * @param op OpenAPI operation descriptor
 * @param reg Owning API registration
 * @param state Collector state
 * @param handlers Output handler map
 * @returns {void}
 */
function registerOperationTargets(
  op: OpenApiOperation,
  reg: ApiRegistration,
  state: CollectorState,
  handlers: Map<string, HandlerRecord>
): void {
  const pythonic = reg.pythonicParamsOverride ?? reg.app.pythonicParams ?? false
  for (const target of computeOperationTargets(op, reg.resolverOverride)) {
    for (const match of resolvePythonTarget(target.moduleName, target.symbolName, state)) {
      const funcName = typeof match.funcNode.id?.name === 'string' ? match.funcNode.id.name : ''
      if (!funcName) continue
      const requestReceivers = collectHandlerRequestReceivers(match.file, match.funcNode, state.localTopModules)
      upsertHandlerRecord(handlers, {
        file: match.file,
        funcNode: match.funcNode,
        funcName,
        receiverType: match.receiverType,
        routePath: op.path,
        apiMode: reg.app.apiMode,
        paramNames: matchOpenApiHandlerParams(match.funcNode, op.paramNames, pythonic),
        requestReceivers,
      })
    }
  }
}

/**
 * Discovers Connexion OpenAPI entrypoints and scoped taint sources across parsed Python AST files.
 * @param filenameAstObj Map of absolute Python file paths to parsed UAST root nodes
 * @param baseDir Project root directory
 * @returns {ConnexionCollectionResult} Entrypoints, scoped taint sources, and discovered route paths
 */
export function findConnexionEntryPointAndSource(
  filenameAstObj: Record<string, any>,
  baseDir: string
): ConnexionCollectionResult {
  const filePaths = Object.keys(filenameAstObj)
  const relPaths = filePaths.map((p) => toRelativePosixPath(p, baseDir))
  const state: CollectorState = {
    baseDir: path.resolve(baseDir),
    filesByAbs: new Map(),
    filesByModule: new Map(),
    localTopModules: collectLocalTopModules(relPaths),
    apiRegs: [],
    directRoutes: [],
    activeFactories: new Set(),
    returnedAppsStack: [],
    tryContextStack: [],
    suppressSideEffectsDepth: 0,
    nextAppId: 1,
  }
  for (const absPath of filePaths) {
    const ast = filenameAstObj[absPath]
    if (!isAstNode(ast)) continue
    const relPath = toRelativePosixPath(absPath, baseDir)
    const moduleName = filePathToModuleName(relPath)
    const funcs = new Map<string, AstNode[]>()
    const classes = new Map<string, AstNode[]>()
    indexDirectDefs(toStatementArray(ast.body), funcs, classes)
    const fileSym: FileSymbols = {
      absPath: path.resolve(absPath),
      relPath,
      dirPath: path.dirname(path.resolve(absPath)),
      moduleName,
      ast,
      funcs,
      classes,
    }
    state.filesByAbs.set(fileSym.absPath, fileSym)
    if (moduleName) state.filesByModule.set(moduleName, fileSym)
  }
  for (const file of state.filesByAbs.values()) {
    const rootFrame = createScopeFrame(null, false)
    rootFrame.hoistedFuncs = new Map(file.funcs)
    rootFrame.hoistedClasses = new Map(file.classes)
    walkStatements(toStatementArray(file.ast.body), rootFrame, file, state, 0)
  }
  const handlers = new Map<string, HandlerRecord>()
  for (const reg of state.apiRegs) {
    for (const op of loadRegistrationOperations(reg, state)) {
      registerOperationTargets(op, reg, state, handlers)
    }
  }
  for (const direct of state.directRoutes) {
    const funcName = typeof direct.funcNode.id?.name === 'string' ? direct.funcNode.id.name : ''
    if (!funcName) continue
    upsertHandlerRecord(handlers, {
      file: direct.file,
      funcNode: direct.funcNode,
      funcName,
      receiverType: direct.receiverType,
      routePath: direct.routePath,
      apiMode: direct.apiMode,
      paramNames: matchOpenApiHandlerParams(direct.funcNode, extractFlaskRouteParamNames(direct.routePath), false),
      requestReceivers: new Set(direct.requestReceivers),
    })
  }
  return buildCollectionResult(handlers)
}
