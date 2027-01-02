import * as path from 'path'

export const CONNEXION_CHECKER_ID = 'taint_flow_python_connexion_input'
export const CONNEXION_TAINT_TAG = 'PYTHON_INPUT'
export const CONNEXION_PARAM_SOURCE_ATTR = 'connexion_param'
export const CONNEXION_REQUEST_SOURCE_ATTR = 'connexion_request'

export const CONNEXION_APP_CANONICALS = new Set<string>([
  'connexion.App',
  'connexion.FlaskApp',
  'connexion.AsyncApp',
  'connexion.AioHttpApp',
  'connexion.apps.flask_app.FlaskApp',
  'connexion.apps.flask.FlaskApp',
  'connexion.apps.aiohttp_app.AioHttpApp',
  'connexion.apps.aiohttp.AioHttpApp',
  'connexion.apps.asynchronous.AsyncApp',
])

export const CONNEXION_RESOLVER_CANONICALS = new Map<string, string>([
  ['connexion.RelativeResolver', 'relative'],
  ['connexion.resolver.RelativeResolver', 'relative'],
  ['connexion.RestyResolver', 'resty'],
  ['connexion.resolver.RestyResolver', 'resty'],
  ['connexion.MethodResolver', 'method'],
  ['connexion.resolver.MethodResolver', 'method'],
  ['connexion.MethodViewResolver', 'method_view'],
  ['connexion.resolver.MethodViewResolver', 'method_view'],
  ['connexion.Resolver', 'default'],
  ['connexion.resolver.Resolver', 'default'],
])

export const CONNEXION_REQUEST_CANONICALS = new Set<string>(['connexion.request'])

export const CONNEXION_REQUEST_SYNC_ATTRS = new Set<string>([
  'args',
  'form',
  'json',
  'data',
  'values',
  'headers',
  'cookies',
  'files',
  'path',
  'url',
  'full_path',
  'base_url',
  'host',
  'query_string',
])

export const CONNEXION_REQUEST_ASYNC_ATTRS = new Set<string>([
  'query_params',
  'path_params',
  'headers',
  'cookies',
  'url',
  'base_url',
  'path',
  'raw_body',
])

export const CONNEXION_REQUEST_ATTRS = new Set<string>([
  ...CONNEXION_REQUEST_SYNC_ATTRS,
  ...CONNEXION_REQUEST_ASYNC_ATTRS,
])

export const CONNEXION_REQUEST_SYNC_METHODS = new Set<string>(['get_json', 'get_data'])
export const CONNEXION_REQUEST_ASYNC_METHODS = new Set<string>(['json', 'body', 'form', 'files', 'get_body'])

export const CONNEXION_REQUEST_METHODS = new Set<string>([
  ...CONNEXION_REQUEST_SYNC_METHODS,
  ...CONNEXION_REQUEST_ASYNC_METHODS,
])

export const CONNEXION_DICT_ACCESS_METHODS = new Set<string>([
  'get',
  'getlist',
  'get_all',
  'to_dict',
  'items',
  'values',
  'keys',
])

export const CONNEXION_ROUTE_METHODS = new Set<string>(['add_url_rule'])
export const CONNEXION_ROUTE_DECORATORS = new Set<string>(['route', 'get', 'post', 'put', 'delete', 'patch'])
export const CONNEXION_IGNORED_PARAMS = new Set<string>(['self', 'cls'])

export const CONNEXION_SCOPED_ATTRS = new Set<string>([CONNEXION_PARAM_SOURCE_ATTR, CONNEXION_REQUEST_SOURCE_ATTR])

export type ConnexionRequestApiMode = 'flask' | 'aiohttp' | 'async' | 'both'

export interface ConnexionLoc {
  sourcefile?: string
  start?: { line?: number; column?: number }
  end?: { line?: number; column?: number }
}

export interface ConnexionSourceScopeEntry {
  introPoint?: number | string
  kind: string
  path: string
  scopeFunc: string
  scopeFile: string
  attribute?: string
  apiMode?: ConnexionRequestApiMode
  locStart?: number
  locEnd?: number
  locColumnStart?: number
  locColumnEnd?: number
}

export interface ConnexionNodeEnclosingContext {
  enclosingFuncName?: string
  enclosingFuncLoc?: ConnexionLoc
  insideNestedClass: boolean
  shadowedReceivers: Set<string>
  definiteLocals?: Set<string>
  paramNames?: Set<string>
  localAndParamNames?: Set<string>
  localProxyAliases?: Map<string, string>
  seededProxyRoots?: Set<string>
  parentContext?: ConnexionNodeEnclosingContext
}

const MAX_RECEIVER_CHAIN_DEPTH = 32
const MAX_LEXICAL_CHAIN_DEPTH = 32

/**
 * Checks whether a value is a finite integer.
 * @param value Candidate value
 * @returns {boolean} True when value is a finite integer
 */
function isFiniteInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value) && Number.isInteger(value)
}

/**
 * Validates that a 4-coordinate span uses 1-based finite positive ordered bounds.
 * Rejects column 0, negative values, non-finite values, and inverted spans.
 * @param startLine Start line number (1-based)
 * @param startCol Start column number (1-based)
 * @param endLine End line number (1-based)
 * @param endCol End column number (1-based)
 * @returns {boolean} True when span bounds are valid
 */
export function isValidCoordSpan(startLine: unknown, startCol: unknown, endLine: unknown, endCol: unknown): boolean {
  if (
    !isFiniteInteger(startLine) ||
    !isFiniteInteger(startCol) ||
    !isFiniteInteger(endLine) ||
    !isFiniteInteger(endCol)
  ) {
    return false
  }
  if (startLine < 1 || endLine < 1 || startCol < 1 || endCol < 1) return false
  return endLine > startLine || (endLine === startLine && endCol >= startCol)
}

/**
 * Normalizes a file path to forward slashes without duplicate separators.
 * @param rawPath Absolute or relative file path
 * @returns {string} Normalized POSIX-style path string
 */
export function normalizeSourcePath(rawPath: string): string {
  const normalized = path.normalize(rawPath).replace(/\\/g, '/')
  return normalized.replace(/\/{2,}/g, '/')
}

/**
 * Converts a source path into a normalized path relative to baseDir when possible.
 * @param rawPath Absolute or relative file path
 * @param baseDir Project root directory
 * @returns {string} Normalized relative POSIX path
 */
export function toRelativePosixPath(rawPath: string, baseDir: string): string {
  if (!rawPath) return ''
  const resolved = path.isAbsolute(rawPath) ? path.resolve(rawPath) : path.resolve(baseDir, rawPath)
  const rel = path.relative(path.resolve(baseDir), resolved)
  if (rel && !rel.startsWith('..') && !path.isAbsolute(rel)) {
    return normalizeSourcePath(rel)
  }
  return normalizeSourcePath(rawPath)
}

/**
 * Resolves a rule or entrypoint filePath against baseDir.
 * @param filePath Rule file path
 * @param baseDir Project root directory
 * @returns {string} Resolved absolute path
 */
export function resolveRuleFilePath(filePath: string, baseDir: string): string {
  return path.isAbsolute(filePath) ? path.resolve(filePath) : path.resolve(baseDir, filePath)
}

/**
 * Extracts a parameter identifier name from a UAST parameter node.
 * @param param UAST VariableDeclaration or Identifier parameter node
 * @returns {string | null} Parameter name or null
 */
export function getParamName(param: any): string | null {
  if (!param || typeof param !== 'object') return null
  if (param.type === 'Identifier' && typeof param.name === 'string') return param.name
  if (param.id?.type === 'Identifier' && typeof param.id.name === 'string') return param.id.name
  if (typeof param.name === 'string') return param.name
  return null
}

/**
 * Checks whether a module or symbol name belongs to the connexion package.
 * @param name Dotted Python module or symbol path
 * @returns {boolean} True when name is connexion or a submodule of connexion
 */
export function isConnexionModuleName(name: string): boolean {
  return name === 'connexion' || name.startsWith('connexion.')
}

/**
 * Checks whether a canonical symbol refers to a concrete Connexion application class.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True for Connexion App/FlaskApp/AsyncApp/AioHttpApp classes
 */
export function isConnexionAppCanonical(canonical: string | null): boolean {
  return canonical !== null && CONNEXION_APP_CANONICALS.has(canonical)
}

/**
 * Returns the request API mode implied by a canonical Connexion application class.
 * `FlaskApp` supports both Flask v2/v3 sync attrs and Connexion 3.1 top-level `connexion.request`.
 * `AioHttpApp` (Connexion 2.x only) does NOT expose Connexion 3 async `query_params`/`get_body()`.
 * @param canonical Resolved canonical app class name
 * @returns {ConnexionRequestApiMode} Mode for request attr/method filtering
 */
export function getConnexionAppApiMode(canonical: string | null): ConnexionRequestApiMode {
  if (!canonical) return 'both'
  if (canonical.includes('AsyncApp')) return 'async'
  if (canonical.includes('AioHttpApp')) return 'aiohttp'
  if (canonical.includes('FlaskApp')) return 'flask'
  return 'both'
}

/**
 * Returns the resolver kind for a canonical Connexion resolver class name.
 * @param canonical Resolved canonical symbol name
 * @returns {string | null} Resolver kind ('relative'|'resty'|'method'|'method_view'|'default') or null
 */
export function getConnexionResolverKind(canonical: string | null): string | null {
  if (!canonical) return null
  return CONNEXION_RESOLVER_CANONICALS.get(canonical) ?? null
}

/**
 * Checks whether a canonical symbol refers to Connexion's global `request` proxy instance.
 * Does NOT match the `ConnexionRequest` class import.
 * @param canonical Resolved canonical symbol name
 * @returns {boolean} True when canonical is `connexion.request`
 */
export function isConnexionRequestCanonical(canonical: string | null): boolean {
  return canonical !== null && CONNEXION_REQUEST_CANONICALS.has(canonical)
}

/**
 * Checks whether a request attribute belongs to the allowed API mode.
 * Connexion 2.14 `AioHttpApp` has no active Flask request context, so `connexion.request` returns false.
 * @param attrName Request attribute name
 * @param mode Rule request API mode
 * @returns {boolean} True when attribute is valid in the given mode
 */
export function isRequestAttrAllowedInMode(attrName: string, mode: ConnexionRequestApiMode | undefined): boolean {
  if (mode === 'aiohttp') return false
  if (!mode || mode === 'both' || mode === 'flask') return CONNEXION_REQUEST_ATTRS.has(attrName)
  return CONNEXION_REQUEST_ASYNC_ATTRS.has(attrName)
}

/**
 * Checks whether a request method belongs to the allowed API mode.
 * Connexion 2.14 `AioHttpApp` has no active Flask request context, so `connexion.request` returns false.
 * @param methodName Request method name
 * @param mode Rule request API mode
 * @returns {boolean} True when method is valid in the given mode
 */
export function isRequestMethodAllowedInMode(methodName: string, mode: ConnexionRequestApiMode | undefined): boolean {
  if (mode === 'aiohttp') return false
  if (!mode || mode === 'both' || mode === 'flask') return CONNEXION_REQUEST_METHODS.has(methodName)
  return CONNEXION_REQUEST_ASYNC_METHODS.has(methodName)
}

/**
 * Extracts a single non-computed Identifier property segment from a MemberAccess node.
 * @param node AST node to inspect
 * @returns {string | null} Property identifier name or null
 */
function getStaticMemberPropName(node: any): string | null {
  if (node?.type !== 'MemberAccess' || node.computed || node.property?.type !== 'Identifier') return null
  return typeof node.property.name === 'string' && node.property.name ? node.property.name : null
}

/**
 * Formats an Identifier or dotted MemberAccess chain into a dotted receiver path.
 * @param node AST expression node
 * @returns {string | null} Dotted receiver path or null
 */
export function getDottedReceiverPath(node: any): string | null {
  if (!node || typeof node !== 'object') return null
  const parts: string[] = []
  const visited = new Set<object>()
  let cur = node
  for (let depth = 0; cur && typeof cur === 'object' && depth <= MAX_RECEIVER_CHAIN_DEPTH; depth++) {
    if (visited.has(cur)) return null
    visited.add(cur)
    if (cur.type === 'Identifier' && typeof cur.name === 'string') {
      parts.unshift(cur.name)
      return parts.join('.')
    }
    const propName = getStaticMemberPropName(cur)
    if (!propName) return null
    parts.unshift(propName)
    cur = cur.object
  }
  return null
}

/**
 * Extracts URL path parameter names from Flask/Werkzeug route patterns (`<name>` or `<type:name>`).
 * @param pattern Route path pattern string
 * @returns {string[]} Extracted path parameter names
 */
export function extractFlaskRouteParamNames(pattern: string): string[] {
  const names: string[] = []
  const seen = new Set<string>()
  const regex = /<(?:[^<>:]+:)?([a-zA-Z_]\w*)>/g
  let match = regex.exec(pattern)
  while (match !== null) {
    if (match[1] && !seen.has(match[1])) {
      seen.add(match[1])
      names.push(match[1])
    }
    match = regex.exec(pattern)
  }
  return names
}

/**
 * Checks whether a MemberAccess node reads a Connexion request attribute and returns receiver + attr name.
 * @param node UAST MemberAccess node
 * @returns {{ receiver: string; attr: string } | null} Matched receiver and attribute or null
 */
export function getConnexionRequestAttrInfo(node: any): { receiver: string; attr: string } | null {
  if (node?.type !== 'MemberAccess' || node.computed) return null
  const propName = node.property?.type === 'Identifier' ? node.property.name : undefined
  if (typeof propName !== 'string' || !CONNEXION_REQUEST_ATTRS.has(propName)) return null
  const receiver = getDottedReceiverPath(node.object)
  return receiver ? { receiver, attr: propName } : null
}

/**
 * Checks whether a MemberAccess node performs subscript access (including uast4py literal quirk).
 * @param node UAST AST node
 * @returns {boolean} True when node represents subscript access
 */
function isSubscriptMemberAccess(node: any): boolean {
  if (node?.type !== 'MemberAccess') return false
  return node.computed === true || node.property?.type === 'Literal'
}

/**
 * Checks whether a MemberAccess node performs subscript access on a Connexion request attribute.
 * @param node UAST MemberAccess node
 * @returns {{ receiver: string; attr: string } | null} Matched receiver and attribute or null
 */
export function getConnexionRequestSubscriptInfo(node: any): { receiver: string; attr: string } | null {
  if (!isSubscriptMemberAccess(node)) return null
  return getConnexionRequestAttrInfo(node.object)
}

/**
 * Checks whether a CallExpression invokes a Connexion request method or dict getter on a request attribute.
 * @param node UAST CallExpression node
 * @returns {{ receiver: string; method?: string; attr?: string } | null} Request call descriptor or null
 */
export function getConnexionRequestCallInfo(node: any): { receiver: string; method?: string; attr?: string } | null {
  if (node?.type !== 'CallExpression') return null
  const { callee } = node
  if (callee?.type !== 'MemberAccess' || callee.computed) return null
  const methodName = callee.property?.type === 'Identifier' ? callee.property.name : undefined
  if (typeof methodName !== 'string') return null
  if (CONNEXION_REQUEST_METHODS.has(methodName)) {
    const receiver = getDottedReceiverPath(callee.object)
    return receiver ? { receiver, method: methodName } : null
  }
  if (CONNEXION_DICT_ACCESS_METHODS.has(methodName)) {
    const attrInfo = getConnexionRequestAttrInfo(callee.object)
    return attrInfo ? { receiver: attrInfo.receiver, attr: attrInfo.attr } : null
  }
  return null
}

/**
 * Checks whether a candidate function closure matches an EntryPoint's exact 4-coordinate location span.
 * @param fclos Candidate function closure object
 * @param entryPoint EntryPoint metadata from collector
 * @returns {boolean} True when coordinates match exactly
 */
export function matchesEntryPointLoc(fclos: any, entryPoint: any): boolean {
  const loc = fclos?.ast?.node?.loc ?? fclos?.ast?.fdef?.loc
  const start = loc?.start
  const end = loc?.end
  if (
    !isValidCoordSpan(start?.line, start?.column, end?.line, end?.column) ||
    !isValidCoordSpan(entryPoint.funcLocStart, entryPoint.funcColStart, entryPoint.funcLocEnd, entryPoint.funcColEnd)
  ) {
    return false
  }
  return (
    start.line === entryPoint.funcLocStart &&
    start.column === entryPoint.funcColStart &&
    end.line === entryPoint.funcLocEnd &&
    end.column === entryPoint.funcColEnd
  )
}

/**
 * Checks whether a receiver path or its root identifier is shadowed inside an enclosing context.
 * @param context Active enclosing context
 * @param receiverPath Dotted receiver path or parameter identifier
 * @returns {boolean} True when shadowed or rebound
 */
function isReceiverShadowed(context: ConnexionNodeEnclosingContext, receiverPath: string): boolean {
  if (context.shadowedReceivers.has(receiverPath)) return true
  const rootIdent = receiverPath.split('.')[0]
  return Boolean(rootIdent && context.shadowedReceivers.has(rootIdent))
}

/**
 * Checks whether an AST enclosing context matches the rule's target handler coordinates.
 * Fails closed when any span coordinate is missing or invalid.
 * @param context Active enclosing context
 * @param rule Target scoped source rule
 * @returns {boolean} True when context matches the exact handler function span
 */
function matchesHandlerContext(context: ConnexionNodeEnclosingContext, rule: ConnexionSourceScopeEntry): boolean {
  const loc = context.enclosingFuncLoc
  if (
    context.enclosingFuncName !== rule.scopeFunc ||
    !isValidCoordSpan(rule.locStart, rule.locColumnStart, rule.locEnd, rule.locColumnEnd) ||
    !isValidCoordSpan(loc?.start?.line, loc?.start?.column, loc?.end?.line, loc?.end?.column)
  ) {
    return false
  }
  return (
    loc?.start?.line === rule.locStart &&
    loc?.start?.column === rule.locColumnStart &&
    loc?.end?.line === rule.locEnd &&
    loc?.end?.column === rule.locColumnEnd
  )
}

/**
 * Resolves a local proxy alias chain (e.g. `r = req`, `from connexion import request as req`)
 * against the rule's canonical receiver path.
 * @param context Active enclosing context
 * @param sourcePath Receiver path observed at use site
 * @param rulePath Trusted receiver path recorded by collector
 * @returns {boolean} True when sourcePath resolves directly or via local aliases to rulePath
 */
function matchesLocalProxyAlias(context: ConnexionNodeEnclosingContext, sourcePath: string, rulePath: string): boolean {
  const aliases = context.localProxyAliases
  if (!aliases || aliases.size === 0 || !aliases.has(sourcePath)) return false
  let cur = sourcePath
  const visited = new Set<string>()
  for (let depth = 0; depth <= MAX_LEXICAL_CHAIN_DEPTH; depth++) {
    if (visited.has(cur)) return false
    visited.add(cur)
    const next = aliases.get(cur)
    if (!next) return false
    if (next === rulePath) return true
    cur = next
  }
  return false
}

/**
 * Checks whether a receiver is unshadowed and resolves to the target handler rule in lexical scope.
 * @param context Node's immediate enclosing context
 * @param sourcePath Receiver path observed at use site
 * @param rule Target scoped source rule
 * @returns {boolean} True when unshadowed and matching the target handler scope
 */
function matchesContextChain(
  context: ConnexionNodeEnclosingContext,
  sourcePath: string,
  rule: ConnexionSourceScopeEntry
): boolean {
  const rootIdent = sourcePath.split('.')[0]
  let cur: ConnexionNodeEnclosingContext | undefined = context
  for (let depth = 0; cur && depth <= MAX_LEXICAL_CHAIN_DEPTH; depth++) {
    if (cur.insideNestedClass) return false
    if (cur.paramNames?.has(rootIdent)) return false
    const aliasMatched = matchesLocalProxyAlias(cur, sourcePath, rule.path)
    if (aliasMatched && matchesHandlerContext(cur, rule)) return true
    if (isReceiverShadowed(cur, sourcePath)) return false
    if (matchesHandlerContext(cur, rule)) return sourcePath === rule.path
    if (cur.localAndParamNames?.has(rootIdent)) return false
    cur = cur.parentContext
  }
  return false
}

/**
 * Checks whether an AST node location and source path match a scoped Connexion source rule.
 * @param nodeLoc UAST node location
 * @param sourcePath Parameter name or receiver path
 * @param rule Scoped Connexion source rule
 * @param expectedAttr Expected source attribute tag
 * @param baseDir Project root directory
 * @param context Pre-indexed enclosing AST context for node
 * @returns {boolean} True when the rule applies to this exact AST reference
 */
export function matchesScopedConnexionSource(
  nodeLoc: ConnexionLoc | undefined,
  sourcePath: string,
  rule: ConnexionSourceScopeEntry,
  expectedAttr: string,
  baseDir: string,
  context: ConnexionNodeEnclosingContext | undefined
): boolean {
  if (!context || rule.attribute !== expectedAttr || !nodeLoc?.sourcefile) return false
  const nodeRel = toRelativePosixPath(nodeLoc.sourcefile, baseDir)
  const ruleRel = toRelativePosixPath(rule.scopeFile, baseDir)
  if (!nodeRel || nodeRel !== ruleRel) return false
  if (expectedAttr === CONNEXION_PARAM_SOURCE_ATTR) {
    if (rule.path !== sourcePath || context.insideNestedClass || isReceiverShadowed(context, sourcePath)) return false
    return matchesHandlerContext(context, rule)
  }
  return matchesContextChain(context, sourcePath, rule)
}
