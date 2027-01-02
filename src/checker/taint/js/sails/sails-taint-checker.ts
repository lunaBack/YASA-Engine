import * as fs from 'fs'
import * as path from 'path'
import type {
  CallExpression,
  CompileUnit,
  FunctionDefinition,
  MemberAccess,
  Node,
  ObjectExpression,
} from '../../../../types/uast'
import type {
  AccessChain,
  AstSpan,
  FuncSymbolLike,
  SailsCollectedHandler,
  SailsHandlerScope,
  SailsRole,
  SailsRouteTarget,
} from './sails-utils'
import {
  ANONYMOUS_FUNC_NAME,
  CHECKER_ID_SAILS,
  MAX_AST_WALK_DEPTH,
  SAILS_CORE_REQ_SOURCE_PREFIXES,
  SAILS_MIDDLEWARE_REQ_SOURCE_PREFIXES,
  SAILS_REQ_SOURCE_METHODS,
  SAILS_REQ_SOURCE_PREFIXES,
  SKIPPER_SAFE_UPSTREAM_PROPERTIES,
  SKIPPER_UNTRUSTED_FILE_PROPERTIES,
  TAINT_TAG_NAME_SAILS,
  compareSpanSize,
  extractAccessChain,
  extractSpan,
  extractStandaloneActionPath,
  formatSpanKey,
  getArrayElements,
  getBooleanLiteral,
  getNamedCjsExportProp,
  getObjectProperties,
  getObjectPropertyKey,
  getObjectPropertyValue,
  getSailsAppRoot,
  getSourcefile,
  getStringLiteral,
  isArrowFunctionFromSource,
  isAssignmentExpression,
  isCallExpression,
  isCompileUnit,
  isExportStatement,
  isFunctionDefinition,
  isIdentifier,
  isMemberAccess,
  isModuleExportsNode,
  isObjectExpression,
  isSailsBlueprintsFile,
  isSailsClassicControllerFile,
  isSailsControllerDirFile,
  isSailsHttpConfigFile,
  isSailsPoliciesFile,
  isSailsPolicyFile,
  isSailsReqPropertySegments,
  isSailsRouteAddressKey,
  isSailsRoutesFile,
  isSequence,
  isSpanWithin,
  normalizeActionIdentity,
  normalizeControllerName,
  normalizePath,
  normalizeRouteAddressKey,
  parseSailsStringRouteTarget,
  spansEqual,
} from './sails-utils'
import { collectSailsHandlerBindings } from './sails-scope'

/* eslint-disable import/no-commonjs */
const ExpressTaintChecker = require('../express/express-taint-checker')
const IntroduceTaint = require('../../common-kit/source-util')
const EntryPoint = require('../../../../engine/analyzer/common/entrypoint/entrypoint')
const { FunctionValue } = require('../../../../engine/analyzer/common/value/function')
const constValue = require('../../../../util/constant')
const config = require('../../../../config')
const { handleException } = require('../../../../engine/analyzer/common/exception-handler')
const entryPointConfig = require('../../../../engine/analyzer/common/entrypoint/current-entrypoint')
const logger = require('../../../../util/logger')(__filename)
/* eslint-enable import/no-commonjs */

interface ParsedFileEntry {
  filePath: string
  normalizedPath: string
  appRoot: string
  astNode: CompileUnit
  modSym: any
}

type PolicyRuleValue = boolean | string[]

interface PoliciesConfig {
  global?: PolicyRuleValue
  byNamespace: Array<{ base: string; prefix: string; rule: PolicyRuleValue }>
  byActionId: Map<string, PolicyRuleValue>
}

interface CandidateAction {
  handler: SailsCollectedHandler
  actionId: string
  origin: 'route' | 'blueprint'
}

interface RootState {
  appRoot: string
  credibleSails: boolean
  hasSailsImport: boolean
  hasUploadMiddleware: boolean
  uploadMwActionIds: Set<string>
  blueprintsActions: boolean
  routeActionIds: Set<string>
  inlineHandlers: SailsCollectedHandler[]
  activePolicies: Set<string>
  policiesConfig: PoliciesConfig
  candidates: CandidateAction[]
}

interface UploadMwEnv {
  multerIds: Set<string>
  multerInstances: Set<string>
  fileUploadIds: Set<string>
  reqFilesMwIds: Set<string>
  nonReqFilesMwIds: Set<string>
}

interface VarBindingEntry {
  node: Node
  snapshot: VarBindingMap
}

const MULTER_FILES_METHODS: ReadonlySet<string> = new Set(['array', 'fields', 'any'])

/**
 * Create an empty UploadMwEnv tracking Multer imports, instances, express-fileupload, and pre-built middleware ids.
 * @returns {UploadMwEnv} Empty environment
 */
function createUploadMwEnv(): UploadMwEnv {
  return {
    multerIds: new Set(),
    multerInstances: new Set(),
    fileUploadIds: new Set(),
    reqFilesMwIds: new Set(),
    nonReqFilesMwIds: new Set(),
  }
}

/**
 * Snapshot an UploadMwEnv so later reassignments do not mutate earlier config/route extractions.
 * @param env Source UploadMwEnv
 * @returns {UploadMwEnv} Cloned UploadMwEnv
 */
function cloneUploadMwEnv(env: UploadMwEnv): UploadMwEnv {
  return {
    multerIds: new Set(env.multerIds),
    multerInstances: new Set(env.multerInstances),
    fileUploadIds: new Set(env.fileUploadIds),
    reqFilesMwIds: new Set(env.reqFilesMwIds),
    nonReqFilesMwIds: new Set(env.nonReqFilesMwIds),
  }
}

interface VarBindingMap {
  readonly uploadMwEnv: UploadMwEnv
  get(name: string): VarBindingEntry | undefined
  set(name: string, node: Node, snapshot: VarBindingMap): void
  clone(): VarBindingMap
}

/**
 * Create a mutable source-order variable binding map that stores declaration-time snapshots,
 * including the paired `UploadMwEnv` snapshot at each source position.
 * @param initial Optional initial entries
 * @param initialEnv Optional initial UploadMwEnv to clone into this map
 * @returns {VarBindingMap} Binding map instance
 */
function createVarBindingMap(initial?: Map<string, VarBindingEntry>, initialEnv?: UploadMwEnv): VarBindingMap {
  const map = new Map<string, VarBindingEntry>(initial)
  const uploadMwEnv = initialEnv ? cloneUploadMwEnv(initialEnv) : createUploadMwEnv()
  const self: VarBindingMap = {
    uploadMwEnv,
    get: (name: string) => map.get(name),
    set: (name: string, node: Node, snapshot: VarBindingMap) => {
      map.set(name, { node, snapshot })
    },
    clone: () => createVarBindingMap(map, uploadMwEnv),
  }
  return self
}

/**
 * Unwrap top-level statements from a CompileUnit, bounded by MAX_AST_WALK_DEPTH and a visited set.
 * @param body Top-level AST body array
 * @param depth Current recursion depth
 * @param visited Cycle-guard set
 * @returns {Node[]} Flattened top-level statements in source order
 */
function flattenTopLevelStatements(body: unknown, depth = 0, visited = new Set<object>()): Node[] {
  const result: Node[] = []
  if (depth > MAX_AST_WALK_DEPTH || !Array.isArray(body)) return result
  for (const stmt of body) {
    if (!stmt || typeof stmt !== 'object' || visited.has(stmt)) continue
    visited.add(stmt)
    const node = stmt as Node
    if (isSequence(node)) {
      result.push(...flattenTopLevelStatements(node.expressions, depth + 1, visited))
    } else if ((node as { type: string }).type === 'ScopedStatement') {
      result.push(...flattenTopLevelStatements((node as { body?: unknown }).body, depth + 1, visited))
    } else {
      result.push(node)
    }
  }
  return result
}

/**
 * Resolve chained top-level identifier aliases safely, returning the target node along with
 * the declaration-time binding snapshot captured where that target was created.
 * @param node Candidate AST node
 * @param bindings Active source-order binding map
 * @returns {{ node: Node; bindings: VarBindingMap } | undefined} Resolved node and its owning snapshot
 */
function resolveBindingWithSnapshot(
  node: Node | undefined,
  bindings: VarBindingMap
): { node: Node; bindings: VarBindingMap } | undefined {
  let cur: Node | undefined = node
  let curBindings = bindings
  const visited = new Set<string>()
  let steps = 0
  while (cur && isIdentifier(cur) && steps < MAX_AST_WALK_DEPTH) {
    if (visited.has(cur.name)) return undefined
    visited.add(cur.name)
    const entry = curBindings.get(cur.name)
    if (!entry) return { node: cur, bindings: curBindings }
    cur = entry.node
    curBindings = entry.snapshot
    steps++
  }
  return cur ? { node: cur, bindings: curBindings } : undefined
}

/**
 * Resolve chained top-level identifier aliases safely against a source-order binding map.
 * @param node Candidate AST node
 * @param bindings Active source-order binding map
 * @returns {Node | undefined} Resolved target node
 */
function resolveBindingNode(node: Node | undefined, bindings: VarBindingMap): Node | undefined {
  return resolveBindingWithSnapshot(node, bindings)?.node
}

/**
 * Record a resolved top-level binding with its declaration-time snapshot.
 * @param name Identifier name
 * @param rhs Initializer or RHS expression
 * @param bindings Mutable binding map
 */
function storeResolvedBinding(name: string, rhs: Node, bindings: VarBindingMap): void {
  const snap = bindings.clone()
  const res = resolveBindingWithSnapshot(rhs, snap)
  bindings.set(name, res ? res.node : rhs, res ? res.bindings : snap)
}

/**
 * Track source-order top-level variable declarations, named function declarations, and reassignments.
 * Captures a snapshot of `bindings` at each declaration/assignment site.
 * @param stmt Top-level AST statement
 * @param bindings Mutable source-order binding map
 * @returns {boolean} True when statement updated `bindings`
 */
function updateTopLevelBinding(stmt: Node, bindings: VarBindingMap): boolean {
  if (isFunctionDefinition(stmt)) {
    const fnName = isIdentifier(stmt.id) ? stmt.id.name : stmt.name
    if (fnName && !fnName.startsWith('<')) bindings.set(fnName, stmt, bindings.clone())
    return true
  }
  if (stmt.type === 'VariableDeclaration') {
    const decl = stmt as { id?: Node; init?: Node }
    if (isIdentifier(decl.id) && decl.init) storeResolvedBinding(decl.id.name, decl.init, bindings)
    return true
  }
  if (stmt.type === 'ExpressionStatement') {
    const expr = (stmt as { expression?: Node }).expression
    if (isAssignmentExpression(expr) && isIdentifier(expr.left) && expr.right) {
      storeResolvedBinding(expr.left.name, expr.right, bindings)
      return true
    }
  }
  return false
}

/**
 * Return the imported/required module specifier string when `node` is an import or require call.
 * @param node Candidate AST node
 * @returns {string | undefined} Module specifier or undefined
 */
function getImportSpecifier(node: Node): string | undefined {
  if (node.type === 'ImportExpression') {
    return getStringLiteral((node as { from?: Node }).from)
  }
  if (isCallExpression(node) && isIdentifier(node.callee) && node.callee.name === 'require') {
    return getStringLiteral(node.arguments?.[0])
  }
  return undefined
}

/**
 * Push non-metadata child AST nodes onto a DFS traversal stack.
 * @param node Current AST node
 * @param depth Next traversal depth
 * @param stack Mutable DFS stack
 */
function pushChildNodes(node: Node, depth: number, stack: Array<{ node: unknown; depth: number }>): void {
  for (const key of Object.keys(node)) {
    if (key === 'loc' || key === 'parent' || key === '_meta') continue
    const val = (node as unknown as Record<string, unknown>)[key]
    if (Array.isArray(val)) {
      for (const child of val) stack.push({ node: child, depth })
    } else {
      stack.push({ node: val, depth })
    }
  }
}

/**
 * Check whether a CompileUnit imports or requires the `sails` package.
 * @param astNode CompileUnit AST node
 * @returns {boolean} True when an explicit `sails` import/require is present
 */
function fileImportsSails(astNode: CompileUnit): boolean {
  const visited = new Set<Node>()
  const stack: Array<{ node: unknown; depth: number }> = [{ node: astNode, depth: 0 }]
  while (stack.length > 0) {
    const item = stack.pop()!
    if (item.depth > 16 || !item.node || typeof item.node !== 'object') continue
    const n = item.node as Node
    if (visited.has(n)) continue
    visited.add(n)
    if (getImportSpecifier(n) === 'sails') return true
    pushChildNodes(n, item.depth + 1, stack)
  }
  return false
}

/**
 * Check whether a directory's package.json declares `sails` as a dependency.
 * @param appRoot Candidate application root directory
 * @returns {boolean} True when `sails` is listed in dependencies or devDependencies
 */
function packageJsonHasSails(appRoot: string): boolean {
  if (!appRoot) return false
  try {
    const pkgPath = path.join(appRoot, 'package.json')
    if (!fs.existsSync(pkgPath)) return false
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as {
      dependencies?: Record<string, unknown>
      devDependencies?: Record<string, unknown>
    }
    return Boolean(pkg.dependencies?.sails || pkg.devDependencies?.sails)
  } catch (_e: unknown) {
    return false
  }
}

/**
 * Read source file text from disk with caching (used only for arrow vs regular `this` checks).
 * @param filePath Source file path
 * @param cache Per-analysis cache
 * @returns {string | undefined} File contents or undefined when unavailable
 */
function readCachedSourceText(filePath: string, cache: Map<string, string | undefined>): string | undefined {
  const key = normalizePath(filePath)
  if (cache.has(key)) return cache.get(key)
  let text: string | undefined
  try {
    if (fs.existsSync(filePath)) text = fs.readFileSync(filePath, 'utf8')
  } catch (_e: unknown) {
    text = undefined
  }
  cache.set(key, text)
  return text
}

/**
 * Unwrap a config ObjectExpression, optionally descending into a named property on a default export.
 * @param node Candidate AST node
 * @param propName Config property name
 * @param bindings Source-order binding map
 * @param allowNested True for `module.exports` or `export default`
 * @returns {ObjectExpression | undefined} Unwrapped config object
 */
function unwrapConfigObject(
  node: Node | undefined,
  propName: string,
  bindings: VarBindingMap,
  allowNested: boolean
): { obj: ObjectExpression; bindings: VarBindingMap } | undefined {
  const res = resolveBindingWithSnapshot(node, bindings)
  if (!res || !isObjectExpression(res.node)) return undefined
  if (!allowNested) return { obj: res.node, bindings: res.bindings.clone() }
  const nested = resolveBindingWithSnapshot(getObjectPropertyValue(res.node, propName), res.bindings)
  return nested && isObjectExpression(nested.node) ? { obj: nested.node, bindings: nested.bindings.clone() } : undefined
}

/**
 * Match a single top-level statement exporting `propName` using source-order `bindings`.
 * @param stmt Top-level statement
 * @param propName Config property name
 * @param bindings Active source-order bindings
 * @returns {{ obj: ObjectExpression; bindings: VarBindingMap } | undefined} Matched config object and snapshot
 */
function extractConfigObjFromStmt(
  stmt: Node,
  propName: string,
  bindings: VarBindingMap
): { obj: ObjectExpression; bindings: VarBindingMap } | undefined {
  if (stmt.type === 'ExpressionStatement') {
    const expr = (stmt as { expression?: Node }).expression
    if (!isAssignmentExpression(expr)) return undefined
    if (getNamedCjsExportProp(expr.left) === propName) return unwrapConfigObject(expr.right, propName, bindings, false)
    if (isModuleExportsNode(expr.left)) return unwrapConfigObject(expr.right, propName, bindings, true)
    return undefined
  }
  if (isExportStatement(stmt)) {
    const aliasName = isIdentifier(stmt.alias) ? stmt.alias.name : undefined
    if (aliasName === propName) return unwrapConfigObject(stmt.argument, propName, bindings, false)
    if (aliasName === 'default') return unwrapConfigObject(stmt.argument, propName, bindings, true)
  }
  return undefined
}

/**
 * Check whether a call invokes `multer(...)` directly or via a bound multer import identifier.
 * @param node Candidate CallExpression node
 * @param multerIds Identifiers bound to `require('multer')` / `import multer from 'multer'`
 * @returns {boolean} True when node constructs a Multer instance
 */
function isMulterFactoryCall(node: Node | undefined, multerIds: Set<string>): boolean {
  if (!isCallExpression(node) || !node.callee) return false
  if (isIdentifier(node.callee) && multerIds.has(node.callee.name)) return true
  return getImportSpecifier(node.callee) === 'multer'
}

/**
 * Check cached positive/negative `req.files` middleware provenance for an identifier node.
 * @param node Candidate AST node
 * @param env Upload middleware environment
 * @returns {boolean | undefined} True if proven positive, false if proven negative, undefined otherwise
 */
function lookupReqFilesMwIdStatus(node: Node | undefined, env: UploadMwEnv): boolean | undefined {
  if (!isIdentifier(node)) return undefined
  if (env.nonReqFilesMwIds.has(node.name)) return false
  if (env.reqFilesMwIds.has(node.name)) return true
  return undefined
}

/**
 * Check whether a resolved node produces `req.files` middleware (pre-built `reqFilesMwIds`,
 * Multer `.array`/`.fields`/`.any`, or `express-fileupload(...)`).
 * @param node Candidate middleware AST node
 * @param bindings Source-order binding map carrying its paired `uploadMwEnv` snapshot
 * @returns {boolean} True when middleware populates `req.files`
 */
function isReqFilesMiddlewareNode(node: Node | undefined, bindings: VarBindingMap): boolean {
  const directStatus = lookupReqFilesMwIdStatus(node, bindings.uploadMwEnv)
  if (directStatus !== undefined) return directStatus
  const res = resolveBindingWithSnapshot(node, bindings)
  if (!res) return false
  const { node: resolved, bindings: ownerBindings } = res
  const env = ownerBindings.uploadMwEnv
  const resolvedStatus = lookupReqFilesMwIdStatus(resolved, env)
  if (resolvedStatus !== undefined) return resolvedStatus
  if (!isCallExpression(resolved) || !resolved.callee) return false
  if (isIdentifier(resolved.callee) && env.fileUploadIds.has(resolved.callee.name)) return true
  if (getImportSpecifier(resolved.callee) === 'express-fileupload') return true
  if (!isMemberAccess(resolved.callee)) return false
  const methodProp = resolved.callee.property
  if (!isIdentifier(methodProp) || !MULTER_FILES_METHODS.has(methodProp.name)) return false
  const receiver = resolveBindingNode(resolved.callee.object, ownerBindings)
  return (
    isMulterFactoryCall(receiver, env.multerIds) ||
    (isIdentifier(resolved.callee.object) && env.multerInstances.has(resolved.callee.object.name))
  )
}

/**
 * Update upload middleware provenance sets for a single binding `(name = rhs)`,
 * recording pre-built `req.files` middleware ids and revoking stale provenance on reassignment.
 * @param name Target variable name
 * @param rhs Assigned initializer or expression
 * @param bindings Active source-order binding map carrying its mutable `uploadMwEnv`
 */
function updateUploadMwBinding(name: string, rhs: Node, bindings: VarBindingMap): void {
  const env = bindings.uploadMwEnv
  const isBuiltMw = isReqFilesMiddlewareNode(rhs, bindings)
  env.multerIds.delete(name)
  env.multerInstances.delete(name)
  env.fileUploadIds.delete(name)
  env.reqFilesMwIds.delete(name)
  env.nonReqFilesMwIds.delete(name)
  if (isBuiltMw) {
    env.reqFilesMwIds.add(name)
    return
  }
  const spec = getImportSpecifier(rhs)
  if (spec === 'multer') {
    env.multerIds.add(name)
    return
  }
  if (spec === 'express-fileupload') {
    env.fileUploadIds.add(name)
    return
  }
  if (isMulterFactoryCall(resolveBindingNode(rhs, bindings), env.multerIds)) {
    env.multerInstances.add(name)
    return
  }
  env.nonReqFilesMwIds.add(name)
}

/**
 * Update upload middleware provenance sets for declarations and reassignments in source order.
 * @param stmt Top-level statement
 * @param bindings Active source-order binding map carrying its mutable `uploadMwEnv`
 */
function collectUploadMwBindings(stmt: Node, bindings: VarBindingMap): void {
  if (stmt.type === 'VariableDeclaration') {
    const decl = stmt as { id?: Node; init?: Node }
    if (isIdentifier(decl.id) && decl.init) updateUploadMwBinding(decl.id.name, decl.init, bindings)
    return
  }
  if (stmt.type === 'ExpressionStatement') {
    const expr = (stmt as { expression?: Node }).expression
    if (isAssignmentExpression(expr) && isIdentifier(expr.left) && expr.right) {
      updateUploadMwBinding(expr.left.name, expr.right, bindings)
    }
  }
}

/**
 * Extract the latest exported config object and its declaration-time binding snapshot
 * (including the paired `UploadMwEnv` snapshot at that exact source position).
 * @param astNode CompileUnit AST node
 * @param propName Config property name (`routes`, `policies`, `blueprints`, `http`)
 * @returns {{ obj: ObjectExpression; bindings: VarBindingMap } | undefined} Latest config object and snapshot
 */
function extractLatestNamedConfig(
  astNode: CompileUnit,
  propName: string
): { obj: ObjectExpression; bindings: VarBindingMap } | undefined {
  const stmts = flattenTopLevelStatements(astNode.body)
  const bindings = createVarBindingMap()
  let latest: { obj: ObjectExpression; bindings: VarBindingMap } | undefined
  for (const stmt of stmts) {
    collectUploadMwBindings(stmt, bindings)
    if (updateTopLevelBinding(stmt, bindings)) continue
    const candidate = extractConfigObjFromStmt(stmt, propName, bindings)
    if (candidate) latest = { obj: candidate.obj, bindings: candidate.bindings.clone() }
  }
  return latest
}

/**
 * Return true when `config/http.{js,ts}` mounts a `req.files`-populating middleware
 * inside `http.middleware.order` BEFORE `'router'`.
 * @param astNode CompileUnit AST node for `config/http.*`
 * @returns {boolean} True when app-wide `req.files` middleware is actually mounted before `'router'`
 */
function httpConfigEnablesReqFiles(astNode: CompileUnit): boolean {
  const latestHttp = extractLatestNamedConfig(astNode, 'http')
  if (!latestHttp) return false
  const mwRes = resolveBindingWithSnapshot(getObjectPropertyValue(latestHttp.obj, 'middleware'), latestHttp.bindings)
  if (!mwRes || !isObjectExpression(mwRes.node)) return false
  const mwNode = mwRes.node as ObjectExpression
  const orderElems = getArrayElements(resolveBindingNode(getObjectPropertyValue(mwNode, 'order'), mwRes.bindings))
  if (!orderElems) return false
  const orderNames = orderElems.map((el) => getStringLiteral(el)).filter((s): s is string => Boolean(s))
  const routerIdx = orderNames.indexOf('router')
  if (routerIdx <= 0) return false
  return orderNames
    .slice(0, routerIdx)
    .some((name) => isReqFilesMiddlewareNode(getObjectPropertyValue(mwNode, name), mwRes.bindings))
}

/**
 * Extract policy name strings from a string or array-like AST node.
 * @param node Candidate policy node
 * @returns {string[]} Extracted policy names
 */
function extractPolicyNames(node: Node | undefined): string[] {
  const str = getStringLiteral(node)
  if (str) return [str]
  const elems = getArrayElements(node)
  if (!elems) return []
  return elems.map((e) => getStringLiteral(e)).filter((s): s is string => Boolean(s))
}

/**
 * Parse a valid Sails v1.5 policy rule array: either a singleton boolean array (`[true]` / `[false]`)
 * or a non-empty array of policy name strings (`['isAuth', 'isAdmin']`).
 * Mixed boolean/string arrays such as `['isAuth', false]` are invalid and return undefined.
 * @param elems Array element AST nodes
 * @returns {PolicyRuleValue | undefined} Parsed policy rule value or undefined when invalid
 */
function parsePolicyRuleArray(elems: Node[]): PolicyRuleValue | undefined {
  if (elems.length === 0) return undefined
  if (elems.length === 1) {
    const singleBool = getBooleanLiteral(elems[0])
    if (singleBool !== undefined) return singleBool
  }
  const names: string[] = []
  for (const el of elems) {
    const s = getStringLiteral(el)
    if (!s) return undefined
    names.push(s)
  }
  return names
}

/**
 * Parse a single Sails v1.5 policy rule value: boolean (`true` / `false`), singleton boolean array
 * (`[true]` / `[false]`), policy name string (`'isAuth'`), or string array (`['isAuth', 'isAdmin']`).
 * Invalid mixed arrays (e.g. `['isAuth', false]`) return undefined and are ignored.
 * @param node Rule value AST node
 * @returns {PolicyRuleValue | undefined} Parsed policy rule value or undefined when invalid
 */
function parsePolicyRuleValue(node: Node | undefined): PolicyRuleValue | undefined {
  const boolVal = getBooleanLiteral(node)
  if (boolVal !== undefined) return boolVal
  const elems = getArrayElements(node)
  if (elems) return parsePolicyRuleArray(elems)
  const str = getStringLiteral(node)
  return str ? [str] : undefined
}

/**
 * Record entries of a legacy controller policy map (`UserController: { '*': ..., findOne: ... }`).
 * @param ctrlKey Raw controller key
 * @param val Controller policy ObjectExpression
 * @param cfg Mutable PoliciesConfig
 */
function recordControllerPolicyMap(ctrlKey: string, val: ObjectExpression, cfg: PoliciesConfig): void {
  const normCtrl = normalizeControllerName(ctrlKey)
  for (const actProp of getObjectProperties(val)) {
    const actKey = getObjectPropertyKey(actProp.key)
    const rule = parsePolicyRuleValue(actProp.value ?? undefined)
    if (!actKey || rule === undefined) continue
    if (actKey === '*') {
      cfg.byNamespace.push({ base: normCtrl, prefix: `${normCtrl}/`, rule })
    } else {
      cfg.byActionId.set(normalizeActionIdentity(normCtrl, actKey), rule)
    }
  }
}

/**
 * Record a single parsed policy entry from `config/policies.{js,ts}`.
 * @param key Raw policy key
 * @param val Property value AST node
 * @param cfg Mutable PoliciesConfig
 */
function recordSinglePolicyEntry(key: string, val: Node, cfg: PoliciesConfig): void {
  if (key === '*') {
    cfg.global = parsePolicyRuleValue(val)
    return
  }
  if (isObjectExpression(val) && !getArrayElements(val)) {
    recordControllerPolicyMap(key, val, cfg)
    return
  }
  const rule = parsePolicyRuleValue(val)
  if (rule === undefined) return
  const normKey = key.trim().replace(/\\/g, '/').replace(/^\/+/, '').toLowerCase()
  if (normKey.endsWith('/*')) {
    const base = normKey.slice(0, -2)
    cfg.byNamespace.push({ base, prefix: `${base}/`, rule })
  } else {
    cfg.byActionId.set(normalizeActionIdentity(normKey), rule)
  }
}

/**
 * Parse `config/policies.{js,ts}` into a unified PoliciesConfig supporting global rules,
 * namespaced wildcards (`'admin/*'`), legacy controller maps, and boolean `true`/`false` overrides.
 * @param astNode CompileUnit AST node
 * @returns {PoliciesConfig | undefined} Parsed config when Sails policies export is present
 */
function parsePoliciesConfig(astNode: CompileUnit): PoliciesConfig | undefined {
  const found = extractLatestNamedConfig(astNode, 'policies')
  if (!found) return undefined
  const cfg: PoliciesConfig = { byNamespace: [], byActionId: new Map() }
  for (const prop of getObjectProperties(found.obj)) {
    const key = getObjectPropertyKey(prop.key)
    const val = prop.value ?? undefined
    if (key && val) recordSinglePolicyEntry(key, val, cfg)
  }
  cfg.byNamespace.sort((a, b) => b.prefix.length - a.prefix.length)
  return cfg
}

/**
 * Check whether `config/blueprints.{js,ts}` explicitly enables `actions: true`.
 * @param astNode CompileUnit AST node
 * @returns {{ credible: boolean; actionsEnabled: boolean }} Blueprint detection result
 */
function parseBlueprintsConfig(astNode: CompileUnit): { credible: boolean; actionsEnabled: boolean } {
  const found = extractLatestNamedConfig(astNode, 'blueprints')
  if (!found) return { credible: false, actionsEnabled: false }
  const actionsVal = getBooleanLiteral(getObjectPropertyValue(found.obj, 'actions'))
  return { credible: true, actionsEnabled: actionsVal === true }
}

/**
 * Parse an object route target (`{ controller, action, fn, target, policy, cors }`).
 * @param obj Route target ObjectExpression
 * @param sourcefile Source file declaring the route
 * @param bindings Source-order binding map carrying its paired `uploadMwEnv` snapshot
 * @param depth Recursion guard depth
 * @param parseRecursive Recursive route-target parser callback
 * @returns {SailsRouteTarget | undefined} Parsed route target or undefined
 */
function parseObjectRouteTarget(
  obj: ObjectExpression,
  sourcefile: string,
  bindings: VarBindingMap,
  depth: number,
  parseRecursive: (
    value: Node | null | undefined,
    sf: string,
    b: VarBindingMap,
    d: number
  ) => SailsRouteTarget | undefined
): SailsRouteTarget | undefined {
  const policies = extractPolicyNames(getObjectPropertyValue(obj, 'policy'))
  const controllerVal = getStringLiteral(resolveBindingNode(getObjectPropertyValue(obj, 'controller'), bindings))
  const actionVal = getStringLiteral(resolveBindingNode(getObjectPropertyValue(obj, 'action'), bindings))
  // Sails v1.5.14 checks controller/action before wrapper target/fn properties.
  if (controllerVal && actionVal) {
    return { kind: 'action', actionId: normalizeActionIdentity(controllerVal, actionVal), policies, sourcefile }
  }
  if (actionVal) {
    return { kind: 'action', actionId: normalizeActionIdentity(actionVal), policies, sourcefile }
  }
  const targetVal = getObjectPropertyValue(obj, 'target')
  if (targetVal) {
    const parsedTarget = parseRecursive(targetVal, sourcefile, bindings, depth)
    return parsedTarget ? { ...parsedTarget, policies } : undefined
  }
  const fnVal = getObjectPropertyValue(obj, 'fn')
  if (fnVal) {
    const parsedFn = parseRecursive(fnVal, sourcefile, bindings, depth)
    return parsedFn ? { ...parsedFn, policies } : undefined
  }
  return undefined
}

/**
 * Parse a route middleware array sequentially, setting `activatesUploadMw` on targets
 * that appear after a `req.files`-populating middleware element.
 * @param elems Array element AST nodes
 * @param sourcefile Source file declaring the route
 * @param ownerBindings Binding snapshot owning the array (with its paired `uploadMwEnv`)
 * @param depth Next recursion depth
 * @param parseFn Recursive parser callback
 * @returns {SailsRouteTarget | undefined} Composite route target or undefined
 */
function parseRouteArrayElements(
  elems: Node[],
  sourcefile: string,
  ownerBindings: VarBindingMap,
  depth: number,
  parseFn: (value: Node | null | undefined, sf: string, b: VarBindingMap, d: number) => SailsRouteTarget | undefined
): SailsRouteTarget | undefined {
  let seenUploadMw = false
  const items: SailsRouteTarget[] = []
  for (const el of elems) {
    const parsed = parseFn(el, sourcefile, ownerBindings, depth)
    if (!parsed) continue
    if (parsed.isUploadMw) {
      seenUploadMw = true
      continue
    }
    items.push(seenUploadMw ? { ...parsed, activatesUploadMw: true } : parsed)
  }
  return items.length > 0 ? { kind: 'composite', items, sourcefile } : undefined
}

/**
 * Recursively parse any Sails route target, propagating route-local `activatesUploadMw`
 * to targets appearing after an upload middleware call in the same route array.
 * @param value Raw route target node
 * @param sourcefile Source file declaring the route
 * @param bindings Source-order binding map captured at the route assignment (carrying `uploadMwEnv`)
 * @param depth Recursion guard depth
 * @returns {SailsRouteTarget | undefined} Parsed route target or undefined
 */
function parseRouteTargetRecursive(
  value: Node | null | undefined,
  sourcefile: string,
  bindings: VarBindingMap,
  depth = 0
): SailsRouteTarget | undefined {
  if (!value || depth > 16) return undefined
  const directMwStatus = lookupReqFilesMwIdStatus(value, bindings.uploadMwEnv)
  if (directMwStatus === true) return { kind: 'composite', items: [], isUploadMw: true, sourcefile }
  const res = resolveBindingWithSnapshot(value, bindings)
  if (!res) return undefined
  const { node: resolved, bindings: ownerBindings } = res
  if (getBooleanLiteral(resolved) === false) return { kind: 'disabled', sourcefile }
  const strVal = getStringLiteral(resolved)
  if (strVal) return parseSailsStringRouteTarget(strVal, sourcefile)
  if (isFunctionDefinition(resolved)) return { kind: 'inlineFn', fnNodes: [resolved], sourcefile }
  if (directMwStatus !== false && isReqFilesMiddlewareNode(resolved, ownerBindings)) {
    return { kind: 'composite', items: [], isUploadMw: true, sourcefile }
  }
  const elems = getArrayElements(resolved)
  if (elems) return parseRouteArrayElements(elems, sourcefile, ownerBindings, depth + 1, parseRouteTargetRecursive)
  if (isObjectExpression(resolved)) {
    return parseObjectRouteTarget(resolved, sourcefile, ownerBindings, depth + 1, parseRouteTargetRecursive)
  }
  return undefined
}

/**
 * Append inline route handlers for a parsed `inlineFn` target into `rootState`.
 * @param routeKey Normalized route address key
 * @param parsed Inline function route target
 * @param rootState Mutable app root state
 * @param suffix Disambiguator suffix
 * @param hasUpload True when preceded by route-local upload middleware
 */
function recordInlineRouteHandlers(
  routeKey: string,
  parsed: SailsRouteTarget,
  rootState: RootState,
  suffix: string,
  hasUpload: boolean
): void {
  if (!parsed.fnNodes) return
  const sanitizedKey = routeKey.replace(/[^A-Za-z0-9_]/g, '_')
  parsed.fnNodes.forEach((fnNode, idx) => {
    const part = parsed.fnNodes!.length > 1 ? `${suffix}_${idx}` : suffix
    rootState.inlineHandlers.push({
      role: 'inline-route',
      handlerName: `inline_route_${sanitizedKey}${part}`,
      sourcefile: parsed.sourcefile,
      appRoot: rootState.appRoot,
      fnNode,
      reqParamIndex: 0,
      inputsParamIndex: -1,
      allowThisReq: false,
      allowedInputKeys: null,
      allowMiddlewareFiles: hasUpload,
    })
  })
}

/**
 * Record a parsed route target (including mixed middleware arrays) into a RootState.
 * @param routeKey Normalized route address key
 * @param parsed Parsed route target
 * @param rootState Mutable app root state
 * @param suffix Disambiguator for array elements
 * @param inheritedUploadMw True when preceded by upload middleware in the same route array
 */
function recordRouteTarget(
  routeKey: string,
  parsed: SailsRouteTarget,
  rootState: RootState,
  suffix = '',
  inheritedUploadMw = false
): void {
  const hasUpload = inheritedUploadMw || Boolean(parsed.activatesUploadMw)
  if (parsed.policies) {
    for (const p of parsed.policies) rootState.activePolicies.add(p.toLowerCase())
  }
  if (parsed.kind === 'redirect' || parsed.kind === 'disabled') return
  if (parsed.kind === 'composite' && parsed.items) {
    parsed.items.forEach((item, idx) => recordRouteTarget(routeKey, item, rootState, `_${idx}`, hasUpload))
    return
  }
  if (parsed.kind === 'action' && parsed.actionId) {
    rootState.routeActionIds.add(parsed.actionId)
    if (hasUpload) rootState.uploadMwActionIds.add(parsed.actionId)
    return
  }
  if (parsed.kind === 'inlineFn') recordInlineRouteHandlers(routeKey, parsed, rootState, suffix, hasUpload)
}

/**
 * Parse `config/routes.{js,ts}` into a RootState. Duplicate route addresses follow last-write-wins,
 * and overriding a route address with `false` or redirect revokes the earlier target.
 * @param astNode CompileUnit AST node
 * @param sourcefile Source file path
 * @param rootState Mutable app root state
 * @returns {boolean} True when file exports a valid Sails routes object
 */
function indexRoutesFromFile(astNode: CompileUnit, sourcefile: string, rootState: RootState): boolean {
  const res = extractLatestNamedConfig(astNode, 'routes')
  if (!res) return false
  const effectiveByAddress = new Map<string, SailsRouteTarget>()
  for (const prop of getObjectProperties(res.obj)) {
    const rawKey = getObjectPropertyKey(prop.key)
    if (!rawKey || !isSailsRouteAddressKey(rawKey)) continue
    const normKey = normalizeRouteAddressKey(rawKey)
    const parsed = parseRouteTargetRecursive(prop.value, sourcefile, res.bindings, 0)
    if (!parsed) continue
    if (parsed.kind === 'disabled' || parsed.kind === 'redirect') effectiveByAddress.delete(normKey)
    else effectiveByAddress.set(normKey, parsed)
  }
  for (const [normKey, target] of effectiveByAddress.entries()) {
    recordRouteTarget(normKey, target, rootState)
  }
  return true
}

/**
 * Extract one default export node from a single top-level statement if matched.
 * @param stmt Top-level statement
 * @param bindings Active source-order binding map
 * @returns {Node | undefined} Resolved default-exported node
 */
function extractDefaultExportFromStmt(stmt: Node, bindings: VarBindingMap): Node | undefined {
  if (stmt.type === 'ExpressionStatement') {
    const expr = (stmt as { expression?: Node }).expression
    if (isAssignmentExpression(expr) && isModuleExportsNode(expr.left)) {
      return resolveBindingNode(expr.right, bindings)
    }
    return undefined
  }
  if (isExportStatement(stmt)) {
    const aliasName = isIdentifier(stmt.alias) ? stmt.alias.name : undefined
    if (aliasName === 'default') return resolveBindingNode(stmt.argument, bindings)
  }
  return undefined
}

/**
 * Extract the latest default export and source-order bindings from a module CompileUnit.
 * @param astNode CompileUnit AST node
 * @returns {{ node: Node; bindings: VarBindingMap } | undefined} Default export node and bindings
 */
function extractDefaultExport(astNode: CompileUnit): { node: Node; bindings: VarBindingMap } | undefined {
  const stmts = flattenTopLevelStatements(astNode.body)
  const bindings = createVarBindingMap()
  let latest: { node: Node; bindings: VarBindingMap } | undefined
  for (const stmt of stmts) {
    if (updateTopLevelBinding(stmt, bindings)) continue
    const resolved = extractDefaultExportFromStmt(stmt, bindings)
    if (resolved) latest = { node: resolved, bindings: bindings.clone() }
  }
  return latest
}

/**
 * Extract one named exported function from a top-level statement if matched.
 * @param stmt Top-level statement
 * @param bindings Active source-order binding map
 * @returns {{ name: string; fnNode: FunctionDefinition } | undefined} Named function export
 */
function extractNamedFuncFromStmt(
  stmt: Node,
  bindings: VarBindingMap
): { name: string; fnNode: FunctionDefinition } | undefined {
  if (stmt.type === 'ExpressionStatement') {
    const expr = (stmt as { expression?: Node }).expression
    if (!isAssignmentExpression(expr)) return undefined
    const propName = getNamedCjsExportProp(expr.left)
    const rhs = resolveBindingNode(expr.right, bindings)
    return propName && isFunctionDefinition(rhs) ? { name: propName, fnNode: rhs } : undefined
  }
  if (isExportStatement(stmt)) {
    const aliasName = isIdentifier(stmt.alias) ? stmt.alias.name : undefined
    if (!aliasName || aliasName === 'default') return undefined
    const target = resolveBindingNode(stmt.argument, bindings)
    return isFunctionDefinition(target) ? { name: aliasName, fnNode: target } : undefined
  }
  return undefined
}

/**
 * Extract named exported functions (`exports.foo`, `module.exports.foo`, `export const foo`, `export function foo`)
 * using source-order binding resolution.
 * @param astNode CompileUnit AST node
 * @returns {Array<{ name: string; fnNode: FunctionDefinition }>} Named exported functions
 */
function extractNamedExportFunctions(astNode: CompileUnit): Array<{ name: string; fnNode: FunctionDefinition }> {
  const stmts = flattenTopLevelStatements(astNode.body)
  const bindings = createVarBindingMap()
  const results: Array<{ name: string; fnNode: FunctionDefinition }> = []
  for (const stmt of stmts) {
    if (updateTopLevelBinding(stmt, bindings)) continue
    const exp = extractNamedFuncFromStmt(stmt, bindings)
    if (exp) results.push(exp)
  }
  return results
}

/**
 * Extract statically declared Actions2 `inputs` property names (resolving schema aliases).
 * Returns an empty set when `inputs` is omitted or empty so undeclared keys are not blindly tainted.
 * @param obj Actions2 machine ObjectExpression
 * @param bindings Source-order binding map
 * @returns {Set<string>} Declared input keys
 */
function extractActions2InputKeys(obj: ObjectExpression, bindings: VarBindingMap): Set<string> {
  const rawInputs = getObjectPropertyValue(obj, 'inputs')
  const resolved = resolveBindingNode(rawInputs, bindings)
  const keys = new Set<string>()
  if (!isObjectExpression(resolved)) return keys
  for (const prop of getObjectProperties(resolved)) {
    const key = getObjectPropertyKey(prop.key)
    if (key) keys.add(key)
  }
  return keys
}

/**
 * Check whether an object expression is an Actions2 machine definition.
 * For standalone non-`*Controller` files, `{ fn: FunctionDefinition }` alone qualifies;
 * for classic controller properties/files, metadata (`inputs`/`exits`/`friendlyName`) is required
 * so a classic action literally named `fn(req, res)` is never misclassified as Actions2.
 * @param obj Candidate ObjectExpression
 * @param allowFnOnly True only for standalone action files without classic `*Controller` suffix
 * @returns {FunctionDefinition | undefined} Actions2 `fn` node when matched
 */
function matchActions2Object(obj: ObjectExpression, allowFnOnly: boolean): FunctionDefinition | undefined {
  const fnProp = getObjectPropertyValue(obj, 'fn')
  if (!isFunctionDefinition(fnProp)) return undefined
  const hasMetadata = Boolean(
    getObjectPropertyValue(obj, 'inputs') ||
    getObjectPropertyValue(obj, 'exits') ||
    getObjectPropertyValue(obj, 'friendlyName')
  )
  if (hasMetadata) return fnProp
  return allowFnOnly && getObjectProperties(obj).length === 1 ? fnProp : undefined
}

/**
 * Check whether a classic controller object sets `_config: { actions: false }`.
 * @param obj Controller ObjectExpression
 * @param bindings Source-order binding map
 * @returns {boolean} True when blueprint actions are disabled for this controller
 */
function controllerDisablesBlueprintActions(obj: ObjectExpression, bindings: VarBindingMap): boolean {
  const cfgNode = resolveBindingNode(getObjectPropertyValue(obj, '_config'), bindings)
  if (!isObjectExpression(cfgNode)) return false
  return getBooleanLiteral(getObjectPropertyValue(cfgNode, 'actions')) === false
}

/**
 * Build a SailsCollectedHandler for an Actions2 machine object.
 * @param file Parsed file entry
 * @param handlerName Logical handler name
 * @param machineObj Actions2 ObjectExpression
 * @param fnNode Actions2 `fn` FunctionDefinition
 * @param bindings Source-order binding map
 * @returns {SailsCollectedHandler} Actions2 handler descriptor
 */
function createActions2Handler(
  file: ParsedFileEntry,
  handlerName: string,
  machineObj: ObjectExpression,
  fnNode: FunctionDefinition,
  bindings: VarBindingMap
): SailsCollectedHandler {
  return {
    role: 'actions2',
    handlerName,
    sourcefile: file.filePath,
    appRoot: file.appRoot,
    fnNode,
    reqParamIndex: -1,
    inputsParamIndex: 0,
    allowThisReq: true,
    allowedInputKeys: extractActions2InputKeys(machineObj, bindings),
  }
}

/**
 * Build a SailsCollectedHandler for a classic controller action function.
 * @param file Parsed file entry
 * @param handlerName Logical handler name
 * @param fnNode Action FunctionDefinition
 * @returns {SailsCollectedHandler} Classic controller handler descriptor
 */
function createClassicHandler(
  file: ParsedFileEntry,
  handlerName: string,
  fnNode: FunctionDefinition
): SailsCollectedHandler {
  return {
    role: 'controller',
    handlerName,
    sourcefile: file.filePath,
    appRoot: file.appRoot,
    fnNode,
    reqParamIndex: 0,
    inputsParamIndex: -1,
    allowThisReq: false,
    allowedInputKeys: null,
  }
}

/**
 * Build a CandidateAction for one property inside a controller dictionary object.
 * @param file Parsed file entry
 * @param key Action property name
 * @param val Resolved property value node
 * @param bindings Source-order binding map
 * @param actionId Canonical action identity
 * @param origin Whether matched via explicit route or blueprint
 * @returns {CandidateAction | undefined} Candidate action or undefined
 */
function buildControllerPropertyCandidate(
  file: ParsedFileEntry,
  key: string,
  val: Node,
  bindings: VarBindingMap,
  actionId: string,
  origin: 'route' | 'blueprint'
): CandidateAction | undefined {
  if (isFunctionDefinition(val)) {
    return { handler: createClassicHandler(file, actionId, val), actionId, origin }
  }
  if (isObjectExpression(val)) {
    const nestedFn = matchActions2Object(val, false)
    if (nestedFn) {
      return { handler: createActions2Handler(file, actionId, val, nestedFn, bindings), actionId, origin }
    }
  }
  return undefined
}

/**
 * Build candidate actions for one controller/action file exporting an object dictionary.
 * @param file Parsed file entry
 * @param obj Default-exported ObjectExpression
 * @param bindings Source-order binding map
 * @param rootState App root state
 * @param normCtrl Normalized controller identity
 * @returns {CandidateAction[]} Candidate actions
 */
function collectDictControllerCandidates(
  file: ParsedFileEntry,
  obj: ObjectExpression,
  bindings: VarBindingMap,
  rootState: RootState,
  normCtrl: string
): CandidateAction[] {
  const bpAllowed = rootState.blueprintsActions && !controllerDisablesBlueprintActions(obj, bindings)
  const candidates: CandidateAction[] = []
  for (const prop of getObjectProperties(obj)) {
    const key = getObjectPropertyKey(prop.key)
    const val = resolveBindingNode(prop.value ?? undefined, bindings)
    if (!key || key === '_config' || !val) continue
    const actionId = normalizeActionIdentity(normCtrl, key)
    const isRouted = rootState.routeActionIds.has(actionId)
    if (!isRouted && !bpAllowed) continue
    const built = buildControllerPropertyCandidate(file, key, val, bindings, actionId, isRouted ? 'route' : 'blueprint')
    if (built) candidates.push(built)
  }
  return candidates
}

/**
 * Collect candidate handlers from an object controller export.
 * @param file Parsed file entry
 * @param obj Default-exported ObjectExpression
 * @param bindings Source-order binding map
 * @param rootState App root state
 * @param normCtrl Normalized controller identity
 * @param actionPath Standalone action relative path
 * @returns {CandidateAction[]} Candidate actions
 */
function collectObjectControllerCandidates(
  file: ParsedFileEntry,
  obj: ObjectExpression,
  bindings: VarBindingMap,
  rootState: RootState,
  normCtrl: string,
  actionPath: string
): CandidateAction[] {
  const isClassicFile = isSailsClassicControllerFile(file.normalizedPath)
  const topActions2Fn = matchActions2Object(obj, !isClassicFile)
  if (!topActions2Fn) {
    return collectDictControllerCandidates(file, obj, bindings, rootState, normCtrl)
  }
  const isRouted = rootState.routeActionIds.has(actionPath)
  if (!isRouted && !rootState.blueprintsActions) return []
  return [
    {
      handler: createActions2Handler(file, actionPath, obj, topActions2Fn, bindings),
      actionId: actionPath,
      origin: isRouted ? 'route' : 'blueprint',
    },
  ]
}

/**
 * Collect candidate Actions2 or classic controller handlers from a file under `api/controllers/`.
 * @param file Parsed file entry
 * @param rootState App root state
 * @returns {CandidateAction[]} Reachable candidate actions before policy `false` filtering
 */
function collectControllerCandidates(file: ParsedFileEntry, rootState: RootState): CandidateAction[] {
  const actionPath = extractStandaloneActionPath(file.normalizedPath)
  const normCtrl = normalizeControllerName(actionPath)
  const defaultExp = extractDefaultExport(file.astNode)

  if (defaultExp && isFunctionDefinition(defaultExp.node)) {
    const isRouted = rootState.routeActionIds.has(actionPath)
    if (!isRouted && !rootState.blueprintsActions) return []
    return [
      {
        handler: createClassicHandler(file, actionPath, defaultExp.node),
        actionId: actionPath,
        origin: isRouted ? 'route' : 'blueprint',
      },
    ]
  }
  if (defaultExp && isObjectExpression(defaultExp.node)) {
    return collectObjectControllerCandidates(
      file,
      defaultExp.node,
      defaultExp.bindings,
      rootState,
      normCtrl,
      actionPath
    )
  }

  const candidates: CandidateAction[] = []
  for (const exp of extractNamedExportFunctions(file.astNode)) {
    const actionId = normalizeActionIdentity(normCtrl, exp.name)
    const isRouted = rootState.routeActionIds.has(actionId)
    if (!isRouted && !rootState.blueprintsActions) continue
    candidates.push({
      handler: createClassicHandler(file, actionId, exp.fnNode),
      actionId,
      origin: isRouted ? 'route' : 'blueprint',
    })
  }
  return candidates
}

/**
 * Resolve the effective policy rule for a canonical action identity.
 * Precedence: exact action identity -> longest matching namespace wildcard (`'admin/*'`) -> global `'*'`.
 * @param cfg Policies configuration
 * @param actionId Canonical lowercased action identity
 * @returns {PolicyRuleValue | undefined} Effective policy rule
 */
function resolveActionPolicyRule(cfg: PoliciesConfig, actionId: string): PolicyRuleValue | undefined {
  const exact = cfg.byActionId.get(actionId)
  if (exact !== undefined) return exact
  for (const ns of cfg.byNamespace) {
    if (actionId === ns.base || actionId.startsWith(ns.prefix)) return ns.rule
  }
  return cfg.global
}

/**
 * Apply policy filtering (`false` blocks action) and collect activated policy names per app root.
 * @param rootState Mutable app root state
 * @returns {SailsCollectedHandler[]} Permitted controller/Actions2 handlers
 */
function filterCandidatesAndActivatePolicies(rootState: RootState): SailsCollectedHandler[] {
  const permitted: SailsCollectedHandler[] = []
  for (const cand of rootState.candidates) {
    const rule = resolveActionPolicyRule(rootState.policiesConfig, cand.actionId)
    if (rule === false) continue
    if (Array.isArray(rule)) {
      for (const name of rule) rootState.activePolicies.add(name.toLowerCase())
    }
    permitted.push(cand.handler)
  }
  return permitted
}

/**
 * Collect a policy middleware handler from `api/policies/` when activated by `config/policies.*` or routes.
 * @param file Parsed file entry
 * @param rootState App root state
 * @returns {SailsCollectedHandler[]} Activated policy handler or empty array
 */
function collectPolicyHandlers(file: ParsedFileEntry, rootState: RootState): SailsCollectedHandler[] {
  const baseName = (file.normalizedPath.split('/').pop() || '').replace(/\.(js|ts|cjs|mjs)$/i, '')
  if (!baseName || !rootState.activePolicies.has(baseName.toLowerCase())) return []
  const defaultExp = extractDefaultExport(file.astNode)
  if (!defaultExp || !isFunctionDefinition(defaultExp.node)) return []
  return [
    {
      role: 'policy',
      handlerName: `policy.${baseName}`,
      sourcefile: file.filePath,
      appRoot: file.appRoot,
      fnNode: defaultExp.node,
      reqParamIndex: 0,
      inputsParamIndex: -1,
      allowThisReq: false,
      allowedInputKeys: null,
    },
  ]
}

/**
 * Create an empty RootState for a Sails application root.
 * @param appRoot Normalized application root path
 * @returns {RootState} Initialized RootState
 */
function createRootState(appRoot: string): RootState {
  return {
    appRoot,
    credibleSails: packageJsonHasSails(appRoot),
    hasSailsImport: false,
    hasUploadMiddleware: false,
    uploadMwActionIds: new Set(),
    blueprintsActions: false,
    routeActionIds: new Set(),
    inlineHandlers: [],
    activePolicies: new Set(),
    policiesConfig: { byNamespace: [], byActionId: new Map() },
    candidates: [],
  }
}

/**
 * Index `topScope.context.funcs` by normalized source file path.
 * @param analyzer Analyzer instance
 * @returns {Map<string, FuncSymbolLike[]>} Function symbols grouped by file
 */
function buildFuncsByFileIndex(analyzer: any): Map<string, FuncSymbolLike[]> {
  const index = new Map<string, FuncSymbolLike[]>()
  const funcs = analyzer?.topScope?.context?.funcs
  if (!funcs || typeof funcs !== 'object') return index
  for (const fclos of Object.values(funcs) as FuncSymbolLike[]) {
    if (!fclos || fclos.vtype !== 'fclos') continue
    const file = normalizePath(getSourcefile(fclos.ast?.node))
    if (!file) continue
    const list = index.get(file)
    if (list) list.push(fclos)
    else index.set(file, [fclos])
  }
  return index
}

/**
 * Look up a function symbol in the file index by AST node reference or exact 4-coord span.
 * @param funcsByFile Pre-indexed function symbols
 * @param sourcefile Handler source file path
 * @param fnNode Handler AST node
 * @returns {FuncSymbolLike | undefined} Matched symbol or undefined
 */
function findSymbolByNodeOrSpan(
  funcsByFile: Map<string, FuncSymbolLike[]>,
  sourcefile: string,
  fnNode: FunctionDefinition
): FuncSymbolLike | undefined {
  const candidates = funcsByFile.get(normalizePath(sourcefile))
  if (!candidates) return undefined
  const targetSpan = extractSpan(fnNode.loc)
  for (const fclos of candidates) {
    const fNode = fclos.ast?.node
    if (!fNode) continue
    if (fNode === fnNode) return fclos
    const fSpan = extractSpan(fNode.loc)
    if (targetSpan && fSpan && spansEqual(targetSpan, fSpan)) return fclos
  }
  return undefined
}

/**
 * Resolve or synthesize a FunctionValue closure for a collected Sails handler.
 * @param funcsByFile Pre-indexed function symbols
 * @param modSym Module symbol owning the file
 * @param handler Collected Sails handler descriptor
 * @returns {FuncSymbolLike | undefined} Resolved function symbol
 */
function resolveHandlerSymbol(
  funcsByFile: Map<string, FuncSymbolLike[]>,
  modSym: any,
  handler: SailsCollectedHandler
): FuncSymbolLike | undefined {
  const exact = findSymbolByNodeOrSpan(funcsByFile, handler.sourcefile, handler.fnNode)
  if (exact) return exact
  const parentScope = modSym?.parent ?? modSym
  if (!parentScope) return undefined
  const span = extractSpan(handler.fnNode.loc)
  const spanSuffix = span ? `_${span.startLine}_${span.startCol}_${span.endLine}_${span.endCol}` : ''
  const parentQid = parentScope.qid || normalizePath(handler.sourcefile)
  const sid = handler.handlerName || handler.fnNode.name || ANONYMOUS_FUNC_NAME
  const closure = new FunctionValue(parentQid, {
    sid,
    qid: `${parentQid}.${sid}${spanSuffix}`,
    parent: parentScope,
    ast: handler.fnNode,
    overloaded: [handler.fnNode],
    fdef: handler.fnNode,
    _this: parentScope,
  }) as FuncSymbolLike
  if (closure.ast) {
    const astRef = closure.ast as unknown as { fdef?: FunctionDefinition; node?: FunctionDefinition }
    astRef.fdef = handler.fnNode
    astRef.node = handler.fnNode
  }
  return closure
}

/**
 * Build a deduplication key for a Sails handler using normalized path, span, and role.
 * @param filePath Handler file path
 * @param fnNode Handler AST node
 * @param role Handler role
 * @returns {string} Deduplication key
 */
function buildHandlerDedupKey(filePath: string, fnNode: FunctionDefinition, role: SailsRole): string {
  const span = extractSpan(fnNode.loc)
  const spanKey = span ? formatSpanKey(span) : ANONYMOUS_FUNC_NAME
  return `${normalizePath(filePath)}::${spanKey}::${role}`
}

/**
 * Check whether a MemberAccess node is directly the callee of an enclosing CallExpression.
 * @param node Candidate MemberAccess node
 * @returns {boolean} True when node is directly called
 */
function isCallCallee(node: Node): boolean {
  const { parent } = node as unknown as { parent?: Node }
  return Boolean(parent && isCallExpression(parent) && parent.callee === node)
}

/**
 * Determine whether an access chain represents a valid Sails request root (`req` alias or Actions2 `this.req`).
 * @param chain Flattened access chain
 * @param scope Registered handler scope
 * @returns {boolean} True when chain roots at a live request object
 */
function isValidReqChain(chain: AccessChain, scope: SailsHandlerScope): boolean {
  const rootSpan = extractSpan(chain.rootNode.loc)
  if (!rootSpan) return false
  const rootKey = formatSpanKey(rootSpan)
  if (chain.rootType === 'identifier') {
    return (
      scope.validReqRootSpans.has(rootKey) && isSailsReqPropertySegments(chain.segments, scope.allowMiddlewareFiles)
    )
  }
  if (chain.rootType === 'this' && chain.segments[0] === 'req') {
    return (
      scope.validThisSpans.has(rootKey) &&
      isSailsReqPropertySegments(chain.segments.slice(1), scope.allowMiddlewareFiles)
    )
  }
  return false
}

/**
 * Determine whether an access chain represents a valid, schema-allowed Actions2 `inputs.*` access.
 * @param chain Flattened access chain
 * @param scope Registered handler scope
 * @returns {boolean} True when chain accesses a live, declared Actions2 input
 */
function isValidInputsChain(chain: AccessChain, scope: SailsHandlerScope): boolean {
  if (chain.rootType !== 'identifier' || chain.segments.length === 0) return false
  const rootSpan = extractSpan(chain.rootNode.loc)
  if (!rootSpan || !scope.validInputsRootSpans.has(formatSpanKey(rootSpan))) return false
  return !(scope.allowedInputKeys !== null && !scope.allowedInputKeys.has(chain.segments[0]))
}

/**
 * Return true when an outer MemberAccess also matches a Sails source so only the outermost node is marked.
 * @param node Current MemberAccess node
 * @param scope Matching handler scope
 * @returns {boolean} True when marking should defer to parent
 */
function shouldDeferToOuterMemberAccess(node: MemberAccess, scope: SailsHandlerScope): boolean {
  const { parent } = node as unknown as { parent?: Node }
  if (!parent || !isMemberAccess(parent) || parent.object !== node || isCallCallee(parent)) return false
  const parentChain = extractAccessChain(parent)
  if (!parentChain) return false
  return isValidReqChain(parentChain, scope) || isValidInputsChain(parentChain, scope)
}

/**
 * Check whether a CallExpression invokes a Sails request getter method on a verified `req` or Actions2 `this.req`.
 * @param node CallExpression AST node
 * @param scope Matching handler scope
 * @returns {string | undefined} Matched method name or undefined
 */
function matchSailsReqMethodCall(node: CallExpression, scope: SailsHandlerScope): string | undefined {
  const { callee } = node
  if (!isMemberAccess(callee)) return undefined
  const chain = extractAccessChain(callee)
  if (!chain || chain.segments.length === 0) return undefined
  const methodName = chain.segments[chain.segments.length - 1]
  if (!SAILS_REQ_SOURCE_METHODS.has(methodName)) return undefined

  const rootSpan = extractSpan(chain.rootNode.loc)
  if (!rootSpan) return undefined
  const rootKey = formatSpanKey(rootSpan)
  const receiverSegs = chain.segments.slice(0, -1)

  if (chain.rootType === 'identifier' && receiverSegs.length === 0 && scope.validReqRootSpans.has(rootKey)) {
    return methodName
  }
  if (
    chain.rootType === 'this' &&
    receiverSegs.length === 1 &&
    receiverSegs[0] === 'req' &&
    scope.validThisSpans.has(rootKey)
  ) {
    return methodName
  }
  return undefined
}

/**
 * Check whether an access chain represents a direct Skipper uploaded file metadata access
 * (`files[0].filename` / `files[0].type` inside `req.file(...).upload(...)`).
 * @param chain Flattened access chain
 * @param scope Matching handler scope
 * @returns {boolean} True when reading direct attacker-controlled Skipper uploaded file metadata
 */
function isValidSkipperFilesChain(chain: AccessChain, scope: SailsHandlerScope): boolean {
  if (chain.rootType !== 'identifier' || chain.segments.length !== 2) return false
  const rootSpan = extractSpan(chain.rootNode.loc)
  if (!rootSpan || !scope.skipperFilesRootSpans.has(formatSpanKey(rootSpan))) return false
  return /^\d+$/.test(chain.segments[0]) && SKIPPER_UNTRUSTED_FILE_PROPERTIES.has(chain.segments[1])
}

/**
 * Check whether a MemberAccess targets an undeclared Actions2 `inputs.<key>` property.
 * @param chain Flattened access chain
 * @param scope Matching handler scope
 * @returns {boolean} True when accessing an undeclared key on a live Actions2 `inputs` parameter
 */
function isUndeclaredActions2Input(chain: AccessChain, scope: SailsHandlerScope): boolean {
  if (chain.rootType !== 'identifier' || chain.segments.length === 0 || scope.allowedInputKeys === null) return false
  const rootSpan = extractSpan(chain.rootNode.loc)
  if (!rootSpan || !scope.validInputsRootSpans.has(formatSpanKey(rootSpan))) return false
  return !scope.allowedInputKeys.has(chain.segments[0])
}

/**
 * Standalone Sails.js (v1.x, JS + TS) taint analysis checker.
 *
 * Subclasses `ExpressTaintChecker` to reuse sink matching and finding construction with zero sink
 * duplication under standalone pack `taint-flow-sails` and taint tag `SAILS_INPUT`.
 * Groups files by Sails application root, uses canonical lowercased action identities, activates
 * explicitly routed actions (or blueprints with `_config.actions !== false`), enforces `config/policies`
 * (including `false` blocks and namespace wildcards), and evaluates handler scopes branch-sensitively.
 */
class SailsTaintChecker extends ExpressTaintChecker {
  static readonly CHECKER_ID_SAILS = CHECKER_ID_SAILS

  static readonly TAINT_TAG_NAME_SAILS = TAINT_TAG_NAME_SAILS

  static readonly SAILS_CORE_REQ_SOURCE_PREFIXES = SAILS_CORE_REQ_SOURCE_PREFIXES

  static readonly SAILS_MIDDLEWARE_REQ_SOURCE_PREFIXES = SAILS_MIDDLEWARE_REQ_SOURCE_PREFIXES

  static readonly SAILS_REQ_SOURCE_PREFIXES = SAILS_REQ_SOURCE_PREFIXES

  static readonly SAILS_REQ_SOURCE_METHODS = SAILS_REQ_SOURCE_METHODS

  static readonly SKIPPER_SAFE_UPSTREAM_PROPERTIES = SKIPPER_SAFE_UPSTREAM_PROPERTIES

  static readonly collectSailsHandlerBindings = collectSailsHandlerBindings

  static readonly parseSailsStringRouteTarget = parseSailsStringRouteTarget

  static readonly normalizeControllerName = normalizeControllerName

  static readonly normalizeActionIdentity = normalizeActionIdentity

  static readonly extractStandaloneActionPath = extractStandaloneActionPath

  static readonly isSailsRouteAddressKey = isSailsRouteAddressKey

  static readonly extractAccessChain = extractAccessChain

  static readonly isArrowFunctionFromSource = isArrowFunctionFromSource

  private readonly handlerScopesByFile = new Map<string, SailsHandlerScope[]>()

  private readonly seenHandlerKeys = new Set<string>()

  private readonly ownedEntryPoints = new Set<any>()

  private readonly sourceCache = new Map<string, string | undefined>()

  /**
   * Construct a Sails taint checker using the standalone checker ID and `SAILS_INPUT` tag.
   * @param resultManager Result manager instance
   */
  constructor(resultManager: any) {
    super(resultManager, CHECKER_ID_SAILS, TAINT_TAG_NAME_SAILS)
  }

  /**
   * Reset all checker-owned state and remove previously owned entrypoints from the analyzer.
   * @param analyzer Analyzer instance
   */
  private resetOwnedState(analyzer: any): void {
    if (Array.isArray(analyzer?.entryPoints) && this.ownedEntryPoints.size > 0) {
      analyzer.entryPoints = analyzer.entryPoints.filter((ep: any) => !this.ownedEntryPoints.has(ep))
    }
    this.ownedEntryPoints.clear()
    this.handlerScopesByFile.clear()
    this.seenHandlerKeys.clear()
    this.sourceCache.clear()
    this.entryPoints = []
  }

  /**
   * Initialize Sails entrypoints and register source rule tags for the analyzer.
   * @param analyzer JavaScript analyzer instance
   */
  triggerAtStartOfAnalyze(analyzer: any): void {
    if (config.analyzer !== 'JavaScriptAnalyzer') return
    this.resetOwnedState(analyzer)
    const { topScope, fileManager } = analyzer
    this.prepareEntryPoints(analyzer, topScope, fileManager)
    for (const ep of this.entryPoints) {
      this.ownedEntryPoints.add(ep)
      analyzer.entryPoints.push(ep)
    }
    this.addSourceTagForSourceScope(this.taintTagName, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(this.taintTagName, this.checkerRuleConfigContent)
  }

  /**
   * Explicit no-op: Sails taint sources are strictly scoped via `triggerAtMemberAccess`
   * and `triggerAtFunctionCallAfter`.
   */
  triggerAtIdentifier(): void {
    // Sails taint sources are strictly scoped to registered handlers.
  }

  /**
   * Append permitted inline, controller/Actions2, and policy handlers for one RootState.
   * @param state Credible Sails RootState
   * @param files Parsed files belonging to this root
   * @param out Destination handler list
   */
  private collectRootPermittedHandlers(
    state: RootState,
    files: ParsedFileEntry[],
    out: Array<{ handler: SailsCollectedHandler; allowMiddlewareFiles: boolean }>
  ): void {
    const pushAll = (handlers: SailsCollectedHandler[]): void => {
      for (const handler of handlers) {
        const enabled =
          state.hasUploadMiddleware ||
          Boolean(handler.allowMiddlewareFiles) ||
          state.uploadMwActionIds.has(handler.handlerName)
        out.push({ handler, allowMiddlewareFiles: enabled })
      }
    }
    pushAll(state.inlineHandlers)
    for (const file of files) {
      if (isSailsControllerDirFile(file.normalizedPath)) {
        state.candidates.push(...collectControllerCandidates(file, state))
      }
    }
    pushAll(filterCandidatesAndActivatePolicies(state))
    for (const file of files) {
      if (isSailsPolicyFile(file.normalizedPath)) {
        pushAll(collectPolicyHandlers(file, state))
      }
    }
  }

  /**
   * Collect all permitted handlers across credible Sails app roots.
   * @param parsedFiles Valid parsed file entries
   * @param rootStates Per-root state map
   * @returns {Array<{ handler: SailsCollectedHandler; allowMiddlewareFiles: boolean }>} Permitted handlers
   */
  private gatherPermittedHandlers(
    parsedFiles: ParsedFileEntry[],
    rootStates: Map<string, RootState>
  ): Array<{ handler: SailsCollectedHandler; allowMiddlewareFiles: boolean }> {
    const filesByRoot = new Map<string, ParsedFileEntry[]>()
    for (const file of parsedFiles) {
      const list = filesByRoot.get(file.appRoot) || []
      list.push(file)
      filesByRoot.set(file.appRoot, list)
    }
    const out: Array<{ handler: SailsCollectedHandler; allowMiddlewareFiles: boolean }> = []
    for (const state of rootStates.values()) {
      if (state.credibleSails) {
        this.collectRootPermittedHandlers(state, filesByRoot.get(state.appRoot) || [], out)
      }
    }
    return out
  }

  /**
   * Discover reachable Sails routes, controllers, Actions2 actions, and activated policies per app root.
   * @param analyzer JavaScript analyzer instance
   * @param topScope Analyzer top-level scope
   * @param fileManager Analyzer file manager map
   */
  prepareEntryPoints(analyzer: any, topScope: any, fileManager: any): void {
    if (config.entryPointMode === 'ONLY_CUSTOM' || !fileManager || typeof fileManager !== 'object') {
      return
    }
    logger.info('YASA collecting sails source and entrypoint...')
    const parsedFiles = this.collectParsedFiles(analyzer, topScope, fileManager)
    const { rootStates, modSymByFile } = this.buildRootStates(parsedFiles)
    const permitted = this.gatherPermittedHandlers(parsedFiles, rootStates)
    const funcsByFile = buildFuncsByFileIndex(analyzer)
    for (const item of permitted) {
      try {
        this.registerCollectedHandler(
          item.handler,
          funcsByFile,
          modSymByFile.get(normalizePath(item.handler.sourcefile)),
          item.allowMiddlewareFiles
        )
      } catch (e: any) {
        handleException(
          e,
          '[sails-taint-checker] An error occurred while registering sails entrypoint',
          '[sails-taint-checker] An error occurred while registering sails entrypoint'
        )
      }
    }
  }

  /**
   * Apply a single parsed file's Sails config and middleware import evidence to its RootState.
   * @param file Parsed file entry
   * @param state Mutable RootState
   */
  private applyFileConfigEvidence(file: ParsedFileEntry, state: RootState): void {
    if (fileImportsSails(file.astNode)) {
      state.credibleSails = true
      state.hasSailsImport = true
    }
    if (isSailsHttpConfigFile(file.normalizedPath) && httpConfigEnablesReqFiles(file.astNode)) {
      state.credibleSails = true
      state.hasUploadMiddleware = true
    }
    if (isSailsRoutesFile(file.normalizedPath) && indexRoutesFromFile(file.astNode, file.filePath, state)) {
      state.credibleSails = true
    } else if (isSailsPoliciesFile(file.normalizedPath)) {
      const policiesCfg = parsePoliciesConfig(file.astNode)
      if (policiesCfg) {
        state.credibleSails = true
        state.policiesConfig = policiesCfg
      }
    } else if (isSailsBlueprintsFile(file.normalizedPath)) {
      const bp = parseBlueprintsConfig(file.astNode)
      if (bp.credible) {
        state.credibleSails = true
        state.blueprintsActions = bp.actionsEnabled
      }
    }
  }

  /**
   * Group parsed files by Sails app root and parse per-root routes, policies, and blueprints configs.
   * @param parsedFiles Valid parsed file entries
   * @returns {{ rootStates: Map<string, RootState>; modSymByFile: Map<string, any> }} Per-root states and module map
   */
  private buildRootStates(parsedFiles: ParsedFileEntry[]): {
    rootStates: Map<string, RootState>
    modSymByFile: Map<string, any>
  } {
    const rootStates = new Map<string, RootState>()
    const modSymByFile = new Map<string, any>()
    for (const file of parsedFiles) {
      modSymByFile.set(file.normalizedPath, file.modSym)
      let state = rootStates.get(file.appRoot)
      if (!state) {
        state = createRootState(file.appRoot)
        rootStates.set(file.appRoot, state)
      }
      this.applyFileConfigEvidence(file, state)
    }
    return { rootStates, modSymByFile }
  }

  /**
   * Collect parsed CompileUnit entries from `fileManager`.
   * @param analyzer Analyzer instance
   * @param topScope Top scope
   * @param fileManager File manager map
   * @returns {ParsedFileEntry[]} Valid parsed file entries
   */
  private collectParsedFiles(analyzer: any, topScope: any, fileManager: Record<string, any>): ParsedFileEntry[] {
    const entries: ParsedFileEntry[] = []
    for (const filePath of Object.getOwnPropertyNames(fileManager)) {
      const fileRecord = fileManager[filePath]
      const astNode = fileRecord?.astNode ?? analyzer?.symbolTable?.get?.(fileRecord)?.ast?.node
      if (!isCompileUnit(astNode)) continue
      const sourcefile = getSourcefile(astNode) || filePath
      const normalizedPath = normalizePath(sourcefile)
      const modSym = topScope?.context?.modules?.members?.get?.(filePath)
      entries.push({
        filePath: sourcefile,
        normalizedPath,
        appRoot: getSailsAppRoot(normalizedPath),
        astNode,
        modSym,
      })
    }
    return entries
  }

  /**
   * Deduplicate, resolve, record lexical binding spans, and emit an EntryPoint for one handler.
   * @param handler Collected Sails handler descriptor
   * @param funcsByFile Pre-indexed function symbols
   * @param modSym Owning module symbol
   * @param allowMiddlewareFiles True when upload middleware provenance allows `req.files`
   */
  private registerCollectedHandler(
    handler: SailsCollectedHandler,
    funcsByFile: Map<string, FuncSymbolLike[]>,
    modSym: any,
    allowMiddlewareFiles: boolean
  ): void {
    const span = extractSpan(handler.fnNode.loc)
    if (!span) return
    const dedupKey = buildHandlerDedupKey(handler.sourcefile, handler.fnNode, handler.role)
    if (this.seenHandlerKeys.has(dedupKey)) return

    const fclos = resolveHandlerSymbol(funcsByFile, modSym, handler)
    if (!fclos || fclos.vtype !== 'fclos') return

    const sourceText = readCachedSourceText(handler.sourcefile, this.sourceCache)
    const bindings = collectSailsHandlerBindings(
      handler.fnNode,
      handler.reqParamIndex,
      handler.inputsParamIndex,
      handler.allowThisReq,
      sourceText
    )
    const normalizedFilePath = normalizePath(handler.sourcefile)
    const scopeEntry: SailsHandlerScope = {
      filePath: handler.sourcefile,
      normalizedFilePath,
      functionName: handler.handlerName,
      role: handler.role,
      span,
      fnNode: handler.fnNode,
      allowedInputKeys: handler.allowedInputKeys,
      allowMiddlewareFiles,
      ...bindings,
    }
    const existing = this.handlerScopesByFile.get(normalizedFilePath)
    if (existing) existing.push(scopeEntry)
    else this.handlerScopesByFile.set(normalizedFilePath, [scopeEntry])

    this.seenHandlerKeys.add(dedupKey)
    const entryPoint = new EntryPoint(constValue.ENGIN_START_FUNCALL)
    entryPoint.scopeVal = fclos.parent ?? modSym?.parent ?? modSym
    entryPoint.argValues = []
    entryPoint.functionName = handler.handlerName
    entryPoint.filePath = handler.sourcefile
    entryPoint.attribute = 'HTTP'
    entryPoint.framework = 'sails'
    entryPoint.sailsRole = handler.role
    entryPoint.funcLocStart = span.startLine
    entryPoint.funcLocEnd = span.endLine
    entryPoint.entryPointSymVal = fclos
    this.entryPoints.push(entryPoint)
  }

  /**
   * Locate the innermost registered Sails handler scope enclosing `node`.
   * @param node AST node under inspection
   * @returns {SailsHandlerScope | undefined} Matching handler scope or undefined
   */
  findMatchingHandlerScope(node: Node | undefined): SailsHandlerScope | undefined {
    const normalizedFile = normalizePath(getSourcefile(node))
    const nodeSpan = extractSpan(node?.loc)
    if (!normalizedFile || !nodeSpan) return undefined

    const scopes = this.handlerScopesByFile.get(normalizedFile)
    if (!scopes || scopes.length === 0) return undefined

    const matches: SailsHandlerScope[] = []
    let bestSize: AstSpan | undefined
    for (const hs of scopes) {
      if (!isSpanWithin(nodeSpan, hs.span)) continue
      if (!bestSize || compareSpanSize(hs.span, bestSize) < 0) {
        bestSize = hs.span
        matches.length = 0
        matches.push(hs)
      } else if (compareSpanSize(hs.span, bestSize) === 0) {
        matches.push(hs)
      }
    }
    if (matches.length <= 1) return matches[0]
    const currentRole = entryPointConfig.getCurrentEntryPoint()?.sailsRole
    if (!currentRole) return undefined
    return matches.find((hs) => hs.role === currentRole)
  }

  /**
   * Mark `SAILS_INPUT` taint on verified `req.*`, Actions2 `this.req.*`, and schema-allowed `inputs.*` accesses.
   * Strips inherited taint on app-controlled Skipper Upstream properties (e.g. `req.file('avatar').fieldName`).
   * @param _analyzer Analyzer instance (unused)
   * @param _scope Scope object (unused)
   * @param node MemberAccess AST node
   * @param _state Execution state (unused)
   * @param info Trigger info carrying `res`
   */
  triggerAtMemberAccess(_analyzer: any, _scope: any, node: any, _state: any, info: any): void {
    if (config.analyzer !== 'JavaScriptAnalyzer' || config.entryPointMode === 'ONLY_CUSTOM' || !info?.res?.taint) {
      return
    }
    if (!isMemberAccess(node) || !extractSpan(node.loc) || isCallCallee(node)) return
    const handlerScope = this.findMatchingHandlerScope(node)
    if (!handlerScope || shouldDeferToOuterMemberAccess(node, handlerScope)) return
    const chain = extractAccessChain(node)
    if (!chain) return
    if (
      isValidReqChain(chain, handlerScope) ||
      isValidInputsChain(chain, handlerScope) ||
      isValidSkipperFilesChain(chain, handlerScope)
    ) {
      IntroduceTaint.markTaintSource(info.res, { path: node, kind: TAINT_TAG_NAME_SAILS })
      return
    }
    if (isUndeclaredActions2Input(chain, handlerScope)) {
      info.res.taint.clear()
    }
  }

  /**
   * Check sinks before function calls without invoking generic JS arg-taint source rules.
   * @param _analyzer Analyzer instance (unused)
   * @param scope Active scope
   * @param node CallExpression AST node
   * @param state Analyzer state
   * @param info Trigger info carrying `fclos` and `callInfo`
   */
  triggerAtFunctionCallBefore(_analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (config.analyzer !== 'JavaScriptAnalyzer') return
    this.checkSinkAtFunctionCall(node, info?.fclos, info?.callInfo, state)
    this.checkByFieldMatch(node, info?.fclos, info?.callInfo, scope, state)
  }

  /**
   * Mark `SAILS_INPUT` taint on return values of verified Sails request getter calls.
   * @param _analyzer Analyzer instance (unused)
   * @param _scope Active scope (unused)
   * @param node CallExpression AST node
   * @param _state Execution state (unused)
   * @param info Trigger info carrying `ret`
   */
  triggerAtFunctionCallAfter(_analyzer: any, _scope: any, node: any, _state: any, info: any): void {
    if (config.analyzer !== 'JavaScriptAnalyzer' || config.entryPointMode === 'ONLY_CUSTOM' || !info?.ret?.taint) {
      return
    }
    if (!isCallExpression(node) || !extractSpan(node.loc)) return
    const handlerScope = this.findMatchingHandlerScope(node)
    if (!handlerScope) return
    const matchedMethod = matchSailsReqMethodCall(node, handlerScope)
    // Skipper req.file() returns an Upstream stream, not raw attacker input; untrusted metadata
    // properties (filename, fd, type) are marked explicitly in triggerAtMemberAccess.
    if (matchedMethod && matchedMethod !== 'file') {
      IntroduceTaint.markTaintSource(info.ret, { path: node, kind: TAINT_TAG_NAME_SAILS })
    }
  }
}

export = SailsTaintChecker
