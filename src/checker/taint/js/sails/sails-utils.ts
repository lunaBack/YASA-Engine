import type {
  AssignmentExpression,
  BaseNode,
  CallExpression,
  CompileUnit,
  ExportStatement,
  FunctionDefinition,
  Identifier,
  Literal,
  MemberAccess,
  Node,
  ObjectExpression,
  ObjectProperty,
  Sequence,
  VariableDeclaration,
} from '../../../../types/uast'

export const CHECKER_ID_SAILS = 'taint_flow_sails_input'
export const TAINT_TAG_NAME_SAILS = 'SAILS_INPUT'
export const ANONYMOUS_FUNC_NAME = '<anonymous>'
export const MAX_AST_WALK_DEPTH = 64
export const MAX_CHAIN_DEPTH = 32

/** Core Sails.js / Express-compatible request properties populated without extra middleware. */
export const SAILS_CORE_REQ_SOURCE_PREFIXES: readonly string[] = [
  'params',
  'query',
  'body',
  'headers',
  'cookies',
  'signedCookies',
  'path',
  'url',
  'originalUrl',
  'ip',
  'ips',
]

/** Extension request properties populated only when upload middleware is present. */
export const SAILS_MIDDLEWARE_REQ_SOURCE_PREFIXES: readonly string[] = ['files']

/** Upload middleware package names that establish provenance for `req.files`. */
export const UPLOAD_MIDDLEWARE_MODULES: ReadonlySet<string> = new Set([
  'multer',
  'express-fileupload',
  'formidable',
  'busboy',
])

/** Default core Sails request source prefixes (excludes middleware-only `files`). */
export const SAILS_REQ_SOURCE_PREFIXES: readonly string[] = [...SAILS_CORE_REQ_SOURCE_PREFIXES]

/** Sails request getter methods whose return value carries request data or Upstream streams. */
export const SAILS_REQ_SOURCE_METHODS: ReadonlySet<string> = new Set(['param', 'allParams', 'file', 'get', 'header'])

/** Skipper Upstream properties that are application-controlled (not attacker input). */
export const SKIPPER_SAFE_UPSTREAM_PROPERTIES: ReadonlySet<string> = new Set([
  'fieldName',
  'maxBytes',
  'maxTimeToBuffer',
  'maxTimeToWaitForFirstFile',
  'maxTimeToWaitForBuffer',
])

/** Skipper upload metadata properties on `upload((err, files) => ...)` carrying attacker-controlled values. */
export const SKIPPER_UNTRUSTED_FILE_PROPERTIES: ReadonlySet<string> = new Set(['filename', 'type'])

export type SailsRole = 'controller' | 'actions2' | 'policy' | 'inline-route'

export interface BindingRole {
  isReq: boolean
  isInputs: boolean
}

export const NO_ROLE: BindingRole = { isReq: false, isInputs: false }
export const REQ_ROLE: BindingRole = { isReq: true, isInputs: false }
export const INPUTS_ROLE: BindingRole = { isReq: false, isInputs: true }

/**
 * Compute the union of two BindingRole bitmasks without losing dual roles.
 * @param a First role
 * @param b Second role
 * @returns {BindingRole} Combined role bitmask
 */
export function joinRoles(a: BindingRole, b: BindingRole): BindingRole {
  return { isReq: a.isReq || b.isReq, isInputs: a.isInputs || b.isInputs }
}

/**
 * Return true when a BindingRole carries `req` or `inputs`.
 * @param role Role mask to inspect
 * @returns {boolean} True when either flag is set
 */
export function hasAnyRole(role: BindingRole): boolean {
  return role.isReq || role.isInputs
}

export interface AstSpan {
  startLine: number
  startCol: number
  endLine: number
  endCol: number
}

export interface AccessChain {
  rootType: 'identifier' | 'this'
  rootName: string
  rootNode: Node
  segments: string[]
}

export interface SailsRouteTarget {
  kind: 'action' | 'inlineFn' | 'redirect' | 'disabled' | 'composite'
  actionId?: string
  policies?: string[]
  fnNodes?: FunctionDefinition[]
  items?: SailsRouteTarget[]
  activatesUploadMw?: boolean
  isUploadMw?: boolean
  sourcefile: string
}

export interface SailsCollectedHandler {
  role: SailsRole
  handlerName: string
  sourcefile: string
  appRoot: string
  fnNode: FunctionDefinition
  reqParamIndex: number
  inputsParamIndex: number
  allowThisReq: boolean
  allowedInputKeys: Set<string> | null
  allowMiddlewareFiles?: boolean
}

export interface SailsHandlerScope {
  filePath: string
  normalizedFilePath: string
  functionName: string
  role: SailsRole
  span: AstSpan
  fnNode: FunctionDefinition
  validReqRootSpans: Set<string>
  validInputsRootSpans: Set<string>
  validThisSpans: Set<string>
  skipperUpstreamSpans: Set<string>
  skipperFilesRootSpans: Set<string>
  allowedInputKeys: Set<string> | null
  allowMiddlewareFiles: boolean
}

export interface FuncSymbolLike {
  vtype?: string
  qid?: string
  sid?: string
  parent?: any
  ast?: { node?: FunctionDefinition }
  object?: any
  members?: Map<string, any>
}

/**
 * Normalize a file path to forward slashes for deterministic cross-platform comparison.
 * @param filePath Raw file path string
 * @returns {string} Normalized path string or empty string
 */
export function normalizePath(filePath: string | undefined): string {
  if (typeof filePath !== 'string' || filePath.length === 0) return ''
  const unified = filePath.replace(/\\/g, '/').replace(/\/+/g, '/')
  return unified.replace(/^([A-Z]):\//, (_, drive: string) => `${drive.toLowerCase()}:/`)
}

/**
 * Return the sourcefile attached to an AST node location.
 * @param node AST node
 * @returns {string | undefined} Source file path if present
 */
export function getSourcefile(node: BaseNode | undefined): string | undefined {
  const sf = node?.loc?.sourcefile
  return typeof sf === 'string' && sf.length > 0 ? sf : undefined
}

/**
 * Check whether a coordinate value is a finite integer at or above minVal.
 * @param value Candidate coordinate
 * @param minVal Minimum allowed integer value
 * @returns {boolean} True when coordinate is valid
 */
function isValidCoord(value: unknown, minVal: number): value is number {
  return typeof value === 'number' && Number.isFinite(value) && Number.isInteger(value) && value >= minVal
}

/**
 * Compare two source positions lexicographically by line and column.
 * @param aLine First line
 * @param aCol First column
 * @param bLine Second line
 * @param bCol Second column
 * @returns {number} Negative if a precedes b, positive if after, zero if equal
 */
export function comparePos(aLine: number, aCol: number, bLine: number, bCol: number): number {
  if (aLine !== bLine) return aLine - bLine
  return aCol - bCol
}

/**
 * Extract a complete validated (startLine, startCol, endLine, endCol) span.
 * Fails closed when any coordinate is missing, non-integer, negative, or inverted.
 * @param loc AST node location metadata
 * @returns {AstSpan | undefined} Validated span or undefined
 */
export function extractSpan(loc: BaseNode['loc'] | undefined): AstSpan | undefined {
  const startLine = loc?.start?.line
  const startCol = loc?.start?.column
  const endLine = loc?.end?.line
  const endCol = loc?.end?.column
  if (
    !isValidCoord(startLine, 1) ||
    !isValidCoord(startCol, 0) ||
    !isValidCoord(endLine, 1) ||
    !isValidCoord(endCol, 0)
  ) {
    return undefined
  }
  if (comparePos(startLine, startCol, endLine, endCol) > 0) return undefined
  return { startLine, startCol, endLine, endCol }
}

/**
 * Format an AstSpan into a deterministic string key.
 * @param span Complete AST span
 * @returns {string} Key string
 */
export function formatSpanKey(span: AstSpan): string {
  return `${span.startLine}:${span.startCol}-${span.endLine}:${span.endCol}`
}

/**
 * Check whether two spans have identical coordinates.
 * @param a First span
 * @param b Second span
 * @returns {boolean} True when identical
 */
export function spansEqual(a: AstSpan, b: AstSpan): boolean {
  return a.startLine === b.startLine && a.startCol === b.startCol && a.endLine === b.endLine && a.endCol === b.endCol
}

/**
 * Check whether an inner span lies completely within an outer span.
 * @param inner Inner span
 * @param outer Outer span
 * @returns {boolean} True when enclosed
 */
export function isSpanWithin(inner: AstSpan, outer: AstSpan): boolean {
  return (
    comparePos(inner.startLine, inner.startCol, outer.startLine, outer.startCol) >= 0 &&
    comparePos(inner.endLine, inner.endCol, outer.endLine, outer.endCol) <= 0
  )
}

/**
 * Compare span sizes so smaller spans sort first.
 * @param a First span
 * @param b Second span
 * @returns {number} Negative if a is smaller than b
 */
export function compareSpanSize(a: AstSpan, b: AstSpan): number {
  const lineDiff = a.endLine - a.startLine - (b.endLine - b.startLine)
  if (lineDiff !== 0) return lineDiff
  return a.endCol - a.startCol - (b.endCol - b.startCol)
}

/**
 * Check whether a candidate value is an AST node with the given type string.
 * @param node Candidate value
 * @param typeName Expected UAST node type
 * @returns {boolean} True when type matches
 */
function hasNodeType(node: unknown, typeName: string): boolean {
  return Boolean(node && typeof node === 'object' && (node as Node).type === typeName)
}

/**
 * Return true if the node is a CompileUnit.
 * @param node Candidate node
 * @returns {boolean} Type guard result
 */
export function isCompileUnit(node: unknown): node is CompileUnit {
  return hasNodeType(node, 'CompileUnit')
}

/**
 * Return true if the node is an Identifier.
 * @param node Candidate node
 * @returns {boolean} Type guard result
 */
export function isIdentifier(node: unknown): node is Identifier {
  return hasNodeType(node, 'Identifier')
}

/**
 * Return true if the node is a ThisExpression.
 * @param node Candidate node
 * @returns {boolean} Type guard result
 */
export function isThisExpression(node: unknown): node is Node {
  return hasNodeType(node, 'ThisExpression')
}

/**
 * Return true if the node is a MemberAccess.
 * @param node Candidate node
 * @returns {boolean} Type guard result
 */
export function isMemberAccess(node: unknown): node is MemberAccess {
  return hasNodeType(node, 'MemberAccess')
}

/**
 * Return true if the node is a CallExpression.
 * @param node Candidate node
 * @returns {boolean} Type guard result
 */
export function isCallExpression(node: unknown): node is CallExpression {
  return hasNodeType(node, 'CallExpression')
}

/**
 * Return true if the node is a FunctionDefinition.
 * @param node Candidate node
 * @returns {boolean} Type guard result
 */
export function isFunctionDefinition(node: unknown): node is FunctionDefinition {
  return hasNodeType(node, 'FunctionDefinition')
}

/**
 * Return true if the node is an ObjectExpression.
 * @param node Candidate node
 * @returns {boolean} Type guard result
 */
export function isObjectExpression(node: unknown): node is ObjectExpression {
  return hasNodeType(node, 'ObjectExpression')
}

/**
 * Return true if the node is an ObjectProperty.
 * @param node Candidate node
 * @returns {boolean} Type guard result
 */
export function isObjectProperty(node: unknown): node is ObjectProperty {
  return hasNodeType(node, 'ObjectProperty')
}

/**
 * Return true if the node is a VariableDeclaration.
 * @param node Candidate node
 * @returns {boolean} Type guard result
 */
export function isVariableDeclaration(node: unknown): node is VariableDeclaration {
  return hasNodeType(node, 'VariableDeclaration')
}

/**
 * Return true if the node is an AssignmentExpression.
 * @param node Candidate node
 * @returns {boolean} Type guard result
 */
export function isAssignmentExpression(node: unknown): node is AssignmentExpression {
  return hasNodeType(node, 'AssignmentExpression')
}

/**
 * Return true if the node is an ExportStatement.
 * @param node Candidate node
 * @returns {boolean} Type guard result
 */
export function isExportStatement(node: unknown): node is ExportStatement {
  return hasNodeType(node, 'ExportStatement')
}

/**
 * Return true if the node is a Sequence node.
 * @param node Candidate node
 * @returns {boolean} Type guard result
 */
export function isSequence(node: unknown): node is Sequence {
  return hasNodeType(node, 'Sequence')
}

/**
 * Return true if the node is a Literal node.
 * @param node Candidate node
 * @returns {boolean} Type guard result
 */
export function isLiteral(node: unknown): node is Literal {
  return hasNodeType(node, 'Literal')
}

/**
 * Return string literal value when node is a string Literal.
 * @param node Candidate node
 * @returns {string | undefined} String value or undefined
 */
export function getStringLiteral(node: unknown): string | undefined {
  if (isLiteral(node) && typeof node.value === 'string') return node.value
  return undefined
}

/**
 * Return boolean literal value when node is a boolean Literal.
 * @param node Candidate node
 * @returns {boolean | undefined} Boolean value or undefined
 */
export function getBooleanLiteral(node: unknown): boolean | undefined {
  if (isLiteral(node) && typeof node.value === 'boolean') return node.value
  return undefined
}

/**
 * Extract a static property name (or non-negative integer index) from a MemberAccess property node.
 * @param prop Property AST node
 * @param computed Whether access is bracket-computed
 * @returns {string | undefined} Static property name or numeric index string
 */
export function getMemberPropertyName(prop: Node | undefined, computed?: boolean): string | undefined {
  if (!prop) return undefined
  if (!computed && isIdentifier(prop)) return prop.name
  const str = getStringLiteral(prop)
  if (str !== undefined) return str
  if (
    computed &&
    isLiteral(prop) &&
    typeof prop.value === 'number' &&
    Number.isInteger(prop.value) &&
    prop.value >= 0
  ) {
    return String(prop.value)
  }
  return undefined
}

/**
 * Extract a static key name from an ObjectProperty key node.
 * @param key Key AST node
 * @returns {string | undefined} Static key name or undefined
 */
export function getObjectPropertyKey(key: Node | undefined): string | undefined {
  if (!key) return undefined
  if (isIdentifier(key)) return key.name
  return getStringLiteral(key)
}

/**
 * Return ObjectProperty entries of an ObjectExpression.
 * @param obj ObjectExpression node
 * @returns {ObjectProperty[]} List of object properties
 */
export function getObjectProperties(obj: ObjectExpression): ObjectProperty[] {
  const props = obj.properties || []
  return props.filter((p): p is ObjectProperty => isObjectProperty(p))
}

/**
 * Look up the last matching static property value on an ObjectExpression (matching JS duplicate-key semantics).
 * @param obj ObjectExpression node
 * @param name Key name
 * @returns {Node | undefined} Last matching property value node if found
 */
export function getObjectPropertyValue(obj: ObjectExpression, name: string): Node | undefined {
  let latest: Node | undefined
  for (const prop of getObjectProperties(obj)) {
    if (getObjectPropertyKey(prop.key) === name) latest = prop.value ?? undefined
  }
  return latest
}

/**
 * Extract array elements from a YASA array-like node (ObjectExpression with sequential integer keys 0..n-1).
 * @param node Candidate array node
 * @returns {Node[] | undefined} Element nodes in index order, or undefined when not array-like
 */
export function getArrayElements(node: unknown): Node[] | undefined {
  if (!node || typeof node !== 'object') return undefined
  if (hasNodeType(node, 'ArrayExpression')) {
    const elems = (node as { elements?: unknown }).elements
    return Array.isArray(elems) ? (elems.filter(Boolean) as Node[]) : undefined
  }
  if (!isObjectExpression(node)) return undefined
  const props = getObjectProperties(node)
  if (props.length === 0) return []
  const elements: Node[] = []
  for (let i = 0; i < props.length; i++) {
    const { key, value } = props[i]
    if (!isLiteral(key) || typeof key.value !== 'number' || key.value !== i || !value) {
      return undefined
    }
    elements.push(value)
  }
  return elements
}

/**
 * Extract a bounded identifier or `this` root plus static property chain from MemberAccess.
 * Uses push() + reverse() and enforces MAX_CHAIN_DEPTH to stay linear and cycle-safe.
 * @param node Candidate MemberAccess AST node
 * @returns {AccessChain | undefined} Flattened chain or undefined
 */
export function extractAccessChain(node: Node | undefined): AccessChain | undefined {
  if (!node) return undefined
  const reversedSegments: string[] = []
  let cur: Node | undefined = node
  const visited = new Set<Node>()
  while (cur && isMemberAccess(cur)) {
    if (visited.has(cur) || reversedSegments.length >= MAX_CHAIN_DEPTH) return undefined
    visited.add(cur)
    const propName = getMemberPropertyName(cur.property, cur.computed)
    if (!propName) return undefined
    reversedSegments.push(propName)
    cur = cur.object
  }
  if (reversedSegments.length === 0) return undefined
  reversedSegments.reverse()
  if (isIdentifier(cur)) {
    return { rootType: 'identifier', rootName: cur.name, rootNode: cur, segments: reversedSegments }
  }
  if (isThisExpression(cur)) {
    return { rootType: 'this', rootName: 'this', rootNode: cur, segments: reversedSegments }
  }
  return undefined
}

/**
 * Scan a function source snippet for a top-level `=>` token before any body `{`.
 * @param snippet Trimmed source text starting at the function node
 * @returns {boolean} True when top-level arrow syntax precedes the body brace
 */
function hasTopLevelArrowBeforeBrace(snippet: string): boolean {
  let parenDepth = 0
  for (let i = 0; i < snippet.length - 1; i++) {
    const ch = snippet[i]
    if (ch === '(') parenDepth++
    else if (ch === ')') parenDepth = Math.max(0, parenDepth - 1)
    else if (ch === '{' && parenDepth === 0) return false
    else if (ch === '=' && snippet[i + 1] === '>' && parenDepth === 0) return true
  }
  return false
}

/**
 * Check whether a FunctionDefinition AST node is an arrow function using its exact source span.
 * Fails closed (returns false) when source text or byte offsets are unavailable.
 * @param fnNode FunctionDefinition AST node
 * @param sourceText Full source text of the file containing `fnNode`
 * @returns {boolean} True when source header confirms arrow function syntax
 */
export function isArrowFunctionFromSource(fnNode: FunctionDefinition, sourceText: string | undefined): boolean {
  if (!sourceText) return false
  const extra = (fnNode as { _meta?: { _extra?: { start?: number; end?: number } } })._meta?._extra
  const start = extra?.start
  const end = extra?.end
  if (typeof start !== 'number' || typeof end !== 'number' || start < 0 || end <= start || end > sourceText.length) {
    return false
  }
  const snippet = sourceText.slice(start, end).trimStart()
  if (/^(?:async\s+)?function\b/.test(snippet)) return false
  return hasTopLevelArrowBeforeBrace(snippet)
}

/**
 * Check whether segments match or extend any allowed Sails request source prefix.
 * @param segments Property segments after `req` (or `this.req`)
 * @param allowMiddlewareFiles True when upload middleware provenance allows `req.files`
 * @returns {boolean} True when segments represent a tainted request property
 */
export function isSailsReqPropertySegments(segments: string[], allowMiddlewareFiles = false): boolean {
  if (segments.length === 0) return false
  const joined = segments.join('.')
  const prefixes = allowMiddlewareFiles
    ? [...SAILS_CORE_REQ_SOURCE_PREFIXES, ...SAILS_MIDDLEWARE_REQ_SOURCE_PREFIXES]
    : SAILS_CORE_REQ_SOURCE_PREFIXES
  return prefixes.some((prefix) => joined === prefix || joined.startsWith(`${prefix}.`))
}

/**
 * Check whether a file path corresponds to a Sails routes config file.
 * @param filePath Normalized or raw file path
 * @returns {boolean} True for `config/routes.{js,ts,cjs,mjs}`
 */
export function isSailsRoutesFile(filePath: string): boolean {
  return /(^|\/)config\/routes\.(js|ts|cjs|mjs)$/i.test(normalizePath(filePath))
}

/**
 * Check whether a file path corresponds to a Sails policies config file.
 * @param filePath Normalized or raw file path
 * @returns {boolean} True for `config/policies.{js,ts,cjs,mjs}`
 */
export function isSailsPoliciesFile(filePath: string): boolean {
  return /(^|\/)config\/policies\.(js|ts|cjs|mjs)$/i.test(normalizePath(filePath))
}

/**
 * Check whether a file path corresponds to a Sails blueprints config file.
 * @param filePath Normalized or raw file path
 * @returns {boolean} True for `config/blueprints.{js,ts,cjs,mjs}`
 */
export function isSailsBlueprintsFile(filePath: string): boolean {
  return /(^|\/)config\/blueprints\.(js|ts|cjs|mjs)$/i.test(normalizePath(filePath))
}

/**
 * Check whether a file path lies inside `api/controllers/`.
 * @param filePath Normalized or raw file path
 * @returns {boolean} True for controller or Actions2 files
 */
export function isSailsControllerDirFile(filePath: string): boolean {
  return /(^|\/)api\/controllers\/.+\.(js|ts|cjs|mjs)$/i.test(normalizePath(filePath))
}

/**
 * Check whether a file path is a classic `*Controller.*` file under `api/controllers/`.
 * @param filePath Normalized or raw file path
 * @returns {boolean} True for classic controller files
 */
export function isSailsClassicControllerFile(filePath: string): boolean {
  return /(^|\/)api\/controllers\/(?:.*\/)?[^/]+Controller\.(js|ts|cjs|mjs)$/i.test(normalizePath(filePath))
}

/**
 * Check whether a file path is a policy file under `api/policies/`.
 * @param filePath Normalized or raw file path
 * @returns {boolean} True for policy files
 */
export function isSailsPolicyFile(filePath: string): boolean {
  return /(^|\/)api\/policies\/.+\.(js|ts|cjs|mjs)$/i.test(normalizePath(filePath))
}

/**
 * Check whether a file path corresponds to a Sails HTTP middleware config file.
 * @param filePath Normalized or raw file path
 * @returns {boolean} True for `config/http.{js,ts,cjs,mjs}`
 */
export function isSailsHttpConfigFile(filePath: string): boolean {
  return /(^|\/)config\/http\.(js|ts|cjs|mjs)$/i.test(normalizePath(filePath))
}

/**
 * Derive the normalized Sails application root directory from a Sails file path.
 * Recognizes `config/{routes,policies,blueprints,http}.*` and `api/{controllers,policies}/**`.
 * @param filePath File path under a Sails app
 * @returns {string} App root path prefix or containing directory
 */
export function getSailsAppRoot(filePath: string): string {
  const norm = normalizePath(filePath)
  const configMatch = norm.match(/^(.*?)\/config\/(?:routes|policies|blueprints|http)\.(?:js|ts|cjs|mjs)$/i)
  if (configMatch) return configMatch[1] || '/'
  const apiMatch = norm.match(/^(.*?)\/api\/(?:controllers|policies)\/.+$/i)
  if (apiMatch) return apiMatch[1] || '/'
  if (/^config\/(?:routes|policies|blueprints|http)\.(?:js|ts|cjs|mjs)$/i.test(norm)) return ''
  if (/^api\/(?:controllers|policies)\/.+$/i.test(norm)) return ''
  const lastSlash = norm.lastIndexOf('/')
  return lastSlash >= 0 ? norm.slice(0, lastSlash) || '/' : ''
}

/**
 * Normalize a Sails controller name by stripping an optional trailing `Controller` and lowercasing.
 * @param name Raw controller name or file basename
 * @returns {string} Normalized controller identifier
 */
export function normalizeControllerName(name: string): string {
  const trimmed = name
    .trim()
    .replace(/\\/g, '/')
    .replace(/\.(js|ts|cjs|mjs)$/i, '')
  const parts = trimmed.split('/')
  const last = parts[parts.length - 1].replace(/controller$/i, '')
  parts[parts.length - 1] = last
  return parts.join('/').toLowerCase()
}

/**
 * Extract the relative path under `api/controllers/` without extension for standalone action matching.
 * @param filePath Source file path
 * @returns {string} Lowercased relative action path or empty string
 */
export function extractStandaloneActionPath(filePath: string): string {
  const normalized = normalizePath(filePath)
  const match = normalized.match(/(?:^|\/)api\/controllers\/(.+)\.(js|ts|cjs|mjs)$/i)
  return match ? match[1].toLowerCase() : ''
}

/**
 * Compute the canonical lowercased Sails action identity (e.g. `user/findone`, `admin/job/run`).
 * Unifies `UserController.findOne`, `user.findOne`, `user/findone`, and nested controller paths.
 * @param controllerOrPath Controller name (optionally with subdirectory) or slash action path
 * @param action Optional action method name
 * @returns {string} Canonical lowercased action identity
 */
export function normalizeActionIdentity(controllerOrPath: string, action?: string): string {
  const cleaned = controllerOrPath
    .trim()
    .replace(/\\/g, '/')
    .replace(/^\/+|\/+$/g, '')
  if (action !== undefined) {
    const normCtrl = normalizeControllerName(cleaned)
    const normAct = action.trim().toLowerCase()
    return normAct ? `${normCtrl}/${normAct}` : normCtrl
  }
  if (cleaned.includes('.')) {
    const dotIdx = cleaned.lastIndexOf('.')
    const ctrlPart = cleaned.slice(0, dotIdx)
    const actPart = cleaned.slice(dotIdx + 1)
    return normalizeActionIdentity(ctrlPart, actPart)
  }
  return cleaned.replace(/\.(js|ts|cjs|mjs)$/i, '').toLowerCase()
}

/**
 * Validate whether a `config/routes` object key is a Sails route address.
 * @param key Route key string
 * @returns {boolean} True when key is a valid Sails route address
 */
export function isSailsRouteAddressKey(key: string): boolean {
  const trimmed = key.trim()
  if (!trimmed) return false
  if (/^r\|/i.test(trimmed)) return true
  if (trimmed.startsWith('/')) return true
  return /^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|ALL)\s+\/\S*/i.test(trimmed)
}

/**
 * Normalize a Sails route address key for deduplication and `false` override matching.
 * @param key Raw route address key
 * @returns {string} Normalized route address key
 */
export function normalizeRouteAddressKey(key: string): string {
  return key.trim().replace(/\s+/g, ' ').toLowerCase()
}

/**
 * Parse a Sails string route target.
 * Leading `/`, `http://`, or `https://` indicates a redirect. All controller/action references normalize to `actionId`.
 * @param target Raw route target string
 * @param sourcefile Source file declaring the route
 * @returns {SailsRouteTarget | undefined} Parsed route target or undefined
 */
export function parseSailsStringRouteTarget(target: string, sourcefile: string): SailsRouteTarget | undefined {
  const trimmed = target.trim()
  if (!trimmed || /\s/.test(trimmed)) return undefined
  if (/^(?:\/|https?:\/\/)/i.test(trimmed)) {
    return { kind: 'redirect', sourcefile }
  }
  return {
    kind: 'action',
    actionId: normalizeActionIdentity(trimmed),
    sourcefile,
  }
}

/**
 * Check whether an AST node represents `module.exports`.
 * @param node Candidate AST node
 * @returns {boolean} True for `module.exports`
 */
export function isModuleExportsNode(node: Node | undefined): boolean {
  return (
    isMemberAccess(node) &&
    isIdentifier(node.object) &&
    node.object.name === 'module' &&
    getMemberPropertyName(node.property, node.computed) === 'exports'
  )
}

/**
 * Check whether an AST node represents `module.exports.<name>` or `exports.<name>`.
 * @param node Candidate AST node
 * @returns {string | undefined} Exported property name or undefined
 */
export function getNamedCjsExportProp(node: Node | undefined): string | undefined {
  if (!isMemberAccess(node)) return undefined
  const prop = getMemberPropertyName(node.property, node.computed)
  if (!prop) return undefined
  if (isModuleExportsNode(node.object)) return prop
  if (isIdentifier(node.object) && node.object.name === 'exports') return prop
  return undefined
}
