/* eslint-disable import/no-commonjs */
type ConnexionRequestApiMode = 'sync' | 'async' | 'both'

interface ConnexionLoc {
  sourcefile?: string
  start?: { line?: number; column?: number }
  end?: { line?: number; column?: number }
}

interface ConnexionSourceScopeEntry {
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

interface ConnexionNodeEnclosingContext {
  enclosingFuncName?: string
  enclosingFuncLoc?: ConnexionLoc
  insideNestedClass: boolean
  shadowedReceivers: Set<string>
  definiteLocals?: Set<string>
  paramNames?: Set<string>
  localAndParamNames?: Set<string>
  localProxyAliases?: Map<string, string>
  seededProxyRoots?: Set<string>
  sourceLinesCache?: Map<string, string[] | null>
  parentContext?: ConnexionNodeEnclosingContext
}

interface TrySnapshotFrame {
  throwContexts: ConnexionNodeEnclosingContext[]
  earlyReturnContexts: ConnexionNodeEnclosingContext[]
}

type ThrowSnapshotStack = TrySnapshotFrame[]

const fs = require('fs')

const {
  CONNEXION_CHECKER_ID,
  CONNEXION_PARAM_SOURCE_ATTR,
  CONNEXION_REQUEST_SOURCE_ATTR,
  CONNEXION_SCOPED_ATTRS,
  CONNEXION_TAINT_TAG,
  getConnexionRequestAttrInfo,
  getConnexionRequestCallInfo,
  getConnexionRequestSubscriptInfo,
  getDottedReceiverPath,
  getParamName,
  isRequestAttrAllowedInMode,
  isRequestMethodAllowedInMode,
  isValidCoordSpan,
  matchesEntryPointLoc,
  matchesScopedConnexionSource,
  normalizeSourcePath,
  resolveRuleFilePath,
  toRelativePosixPath,
} = require('./connexion-util')

const { PythonTaintAbstractChecker } = require('./python-taint-abstract-checker')
const Config = require('../../../config')
const Constant = require('../../../util/constant')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const IntroduceTaint = require('../common-kit/source-util')
const { lodashCloneWithTag } = require('../../../util/clone-util')
const AstUtil = require('../../../util/ast-util')
const {
  findConnexionEntryPointAndSource,
} = require('../../../engine/analyzer/python/connexion/entrypoint-collector/connexion-entrypoint')

const MAX_CONTEXT_WALK_DEPTH = 64
const NON_THROWING_LITERALS = new Set<string>(['None', 'True', 'False'])

/**
 * Checks whether a symbolic value represents a primitive literal that must not be re-tainted.
 * @param val Symbolic value returned for an expression
 * @returns {boolean} True when val is a primitive literal
 */
function isPrimitiveLiteralValue(val: any): boolean {
  if (!val || typeof val !== 'object') return false
  return val.vtype === 'primitive'
}

/**
 * Extracts rebound target names from a single expression node.
 * @param expr Unwrapped expression node
 * @returns {string[]} Rebound identifier or dotted paths
 */
function getReboundFromExpr(expr: any): string[] {
  if (expr.type === 'VariableDeclaration') {
    const isValidInit = Boolean(expr.init) && expr.init.type !== 'ThisExpression'
    if (isValidInit && expr.id?.type === 'Identifier' && typeof expr.id.name === 'string') return [expr.id.name]
    return []
  }
  if (expr.type !== 'AssignmentExpression') return []
  if (expr.left?.type === 'Identifier' && typeof expr.left.name === 'string') return [expr.left.name]
  if (expr.left?.type === 'MemberAccess') {
    const dotted = getDottedReceiverPath(expr.left)
    return dotted ? [dotted] : []
  }
  return []
}

/**
 * Extracts rebound target names from an AssignmentExpression, VariableDeclaration (with init), or Sequence.
 * Guards against cycles and excessive nesting depth.
 * @param stmt Candidate statement AST node
 * @param depth Current recursion depth
 * @param visited Ancestor object set preventing cycles
 * @returns {string[]} Rebound identifier or dotted paths
 */
function getReboundNames(stmt: any, depth: number = 0, visited: Set<object> = new Set()): string[] {
  if (!stmt || typeof stmt !== 'object' || depth > MAX_CONTEXT_WALK_DEPTH || visited.has(stmt)) return []
  visited.add(stmt)
  const expr = stmt.type === 'ExpressionStatement' ? stmt.expression : stmt
  if (!expr || typeof expr !== 'object') return []
  if (expr.type === 'Sequence' && Array.isArray(expr.expressions)) {
    return expr.expressions.flatMap((sub: any) => getReboundNames(sub, depth + 1, visited))
  }
  return getReboundFromExpr(expr)
}

/**
 * Checks whether a VariableDeclaration is a local `from connexion import request [as alias]` or `import connexion`.
 * @param stmt Statement AST node
 * @returns {{ localName: string; target: string } | null} Proxy alias pair or null
 */
function extractLocalRequestImport(stmt: any): { localName: string; target: string } | null {
  if (stmt?.type !== 'VariableDeclaration' || stmt.init?.type !== 'ImportExpression') return null
  const localName = typeof stmt.id?.name === 'string' ? stmt.id.name : null
  if (!localName) return null
  const fromMod = stmt.init.from?.type === 'Literal' ? stmt.init.from.value : null
  const imported = stmt.init.imported?.type === 'Literal' ? stmt.init.imported.value : stmt.init.imported?.name
  if (typeof imported !== 'string') return null
  const canonical = fromMod ? `${fromMod}.${imported}` : imported
  if (canonical === 'connexion.request') return { localName, target: localName }
  if (canonical === 'connexion') return { localName: `${localName}.request`, target: `${localName}.request` }
  return null
}

/**
 * Extracts raw statements from a block node or statement array.
 * @param block ScopedStatement, array, or single statement
 * @returns {any[]} Flat array of statements
 */
function extractBlockStmts(block: any): any[] {
  if (Array.isArray(block)) return block
  if (block && Array.isArray(block.body)) return block.body
  return block ? [block] : []
}

/**
 * Computes the may-reachability union of multiple proxy alias maps across reachable branches.
 * Definite safe overwrites across ALL branches naturally drop the alias from every branch map.
 * @param maps Branch proxy alias maps
 * @returns {Map<string, string>} Merged may-reachability proxy alias map
 */
function unionAliasMaps(maps: Array<Map<string, string> | undefined>): Map<string, string> {
  const out = new Map<string, string>()
  for (const m of maps) {
    if (!m) continue
    for (const [k, v] of m.entries()) {
      if (!out.has(k)) out.set(k, v)
    }
  }
  return out
}

/**
 * Collects trusted module-level `connexion.request` proxy roots from a Python file AST.
 * @param fileAst Root module AST node
 * @returns {Set<string>} Trusted request proxy receiver names (e.g. `request`, `req`, `connexion.request`)
 */
function extractModuleRequestRoots(fileAst: any): Set<string> {
  const roots = new Set<string>()
  for (const stmt of extractBlockStmts(fileAst?.body)) {
    const imp = extractLocalRequestImport(stmt)
    if (imp) {
      roots.add(imp.localName)
      continue
    }
    for (const rebound of getReboundNames(stmt)) roots.delete(rebound)
  }
  return roots
}
/**
 * Computes the intersection of two string sets.
 * @param left First set
 * @param right Second set
 * @returns {Set<string>} Intersection set
 */
function intersectSets(left: Set<string>, right: Set<string>): Set<string> {
  const result = new Set<string>()
  for (const item of left) {
    if (right.has(item)) result.add(item)
  }
  return result
}

/**
 * Computes the intersection across an array of string sets.
 * @param sets Non-empty array of string sets
 * @returns {Set<string>} Intersection set
 */
function intersectAllSets(sets: Array<Set<string>>): Set<string> {
  if (sets.length === 0) return new Set()
  let result = new Set(sets[0])
  for (let i = 1; i < sets.length; i++) result = intersectSets(result, sets[i])
  return result
}

/**
 * Normalizes TryStatement exception handlers into an array.
 * @param node TryStatement AST node
 * @returns {any[]} Handler nodes
 */
function getTryHandlerList(node: any): any[] {
  if (Array.isArray(node.handlers)) return node.handlers
  return node.handler ? [node.handler] : []
}

/**
 * Checks whether an assignment RHS is guaranteed non-throwing.
 * @param rhs RHS AST node
 * @param definiteLocals Identifiers guaranteed bound before this statement
 * @returns {boolean} True when rhs cannot raise
 */
function isSimpleNonThrowingRhs(rhs: any, definiteLocals: Set<string>): boolean {
  if (!rhs || typeof rhs !== 'object') return false
  if (rhs.type === 'Literal') return true
  if (rhs.type !== 'Identifier' || typeof rhs.name !== 'string') return false
  return NON_THROWING_LITERALS.has(rhs.name) || definiteLocals.has(rhs.name)
}

/**
 * Checks whether a statement is a deterministic non-throwing local overwrite.
 * @param stmt Candidate statement AST node
 * @param definiteLocals Identifiers guaranteed bound before this statement
 * @returns {boolean} True when stmt cannot raise before binding
 */
function isDeterministicOverwriteStmt(stmt: any, definiteLocals: Set<string>): boolean {
  const expr = stmt?.type === 'ExpressionStatement' ? stmt.expression : stmt
  if (!expr || typeof expr !== 'object') return false
  if (expr.type === 'AssignmentExpression' && expr.left?.type === 'Identifier') {
    return isSimpleNonThrowingRhs(expr.right, definiteLocals)
  }
  if (expr.type === 'VariableDeclaration' && expr.init && expr.id?.type === 'Identifier') {
    return isSimpleNonThrowingRhs(expr.init, definiteLocals)
  }
  return false
}

/**
 * Classifies whether a statement can raise an exception directly at runtime.
 * Compound `IfStatement` and `TryStatement` handle nested throwing statements internally.
 * Non-throwing `ReturnStatement` (`return`, `return None`, literals, definite locals) returns false.
 * @param stmt Candidate statement AST node
 * @param definiteLocals Identifiers guaranteed bound before this statement
 * @returns {boolean} True when stmt may raise directly
 */
function stmtMayThrow(stmt: any, definiteLocals: Set<string>): boolean {
  if (!stmt || typeof stmt !== 'object') return false
  if (
    stmt.type === 'Noop' ||
    stmt.type === 'EmptyStatement' ||
    stmt.type === 'BreakStatement' ||
    stmt.type === 'ContinueStatement' ||
    stmt.type === 'IfStatement' ||
    stmt.type === 'TryStatement'
  ) {
    return false
  }
  if (stmt.type === 'ReturnStatement') {
    if (stmt.argument === null || stmt.argument === undefined || stmt.argument.type === 'Noop') return false
    return !isSimpleNonThrowingRhs(stmt.argument, definiteLocals)
  }
  if (stmt.type === 'ThrowStatement') return true
  return !isDeterministicOverwriteStmt(stmt, definiteLocals)
}

/**
 * Adds all elements of `names` into `target`.
 * @param target Destination set mutated in place
 * @param names Source set
 * @returns {void}
 */
function addAll(target: Set<string>, names: Set<string>): void {
  for (const name of names) target.add(name)
}

/**
 * Applies definitely bound local names introduced by a single compound statement.
 * @param stmt IfStatement or TryStatement node
 * @param current Active definite local set mutated in place
 * @param recurseBlock Recursive collector
 * @returns {boolean} True when stmt was handled as compound
 */
function applyCompoundDefiniteStmt(
  stmt: any,
  current: Set<string>,
  recurseBlock: (node: any, base: Set<string>) => Set<string>
): boolean {
  if (stmt?.type === 'IfStatement') {
    const altNode = stmt.alternative ?? stmt.alternate
    if (stmt.consequent && altNode) {
      addAll(current, intersectSets(recurseBlock(stmt.consequent, current), recurseBlock(altNode, current)))
    }
    return true
  }
  if (stmt?.type === 'TryStatement') {
    const trySet = recurseBlock(stmt.block ?? stmt.body, current)
    const branchSets = [trySet, ...getTryHandlerList(stmt).map((h) => recurseBlock(h?.body ?? h, current))]
    addAll(current, intersectAllSets(branchSets))
    if (stmt.finalizer) addAll(current, recurseBlock(stmt.finalizer, current))
    return true
  }
  return false
}

/**
 * Collects definitely bound local identifier names across a statement list with depth guards.
 * @param node Block node or statement array
 * @param baseDefinite Initial definite local set
 * @param depth Current recursion depth
 * @returns {Set<string>} Updated definite local set
 */
function applyDefiniteBindings(node: any, baseDefinite: Set<string>, depth: number = 0): Set<string> {
  if (depth > MAX_CONTEXT_WALK_DEPTH) return new Set(baseDefinite)
  const current = new Set(baseDefinite)
  const recurse = (child: any, base: Set<string>): Set<string> => applyDefiniteBindings(child, base, depth + 1)
  for (const stmt of extractBlockStmts(node)) {
    if (applyCompoundDefiniteStmt(stmt, current, recurse)) continue
    for (const rebound of getReboundNames(stmt)) {
      if (!rebound.includes('.')) current.add(rebound)
    }
  }
  return current
}

/**
 * Returns a copy of context replacing shadowedReceivers and optionally definiteLocals/aliases.
 * @param context Base context
 * @param shadowedReceivers Replacement shadowed receiver set
 * @param definiteLocals Optional replacement definite local set
 * @param localProxyAliases Optional replacement proxy alias map
 * @returns {ConnexionNodeEnclosingContext} Updated context
 */
function withContextState(
  context: ConnexionNodeEnclosingContext,
  shadowedReceivers: Set<string>,
  definiteLocals?: Set<string>,
  localProxyAliases?: Map<string, string>
): ConnexionNodeEnclosingContext {
  return {
    enclosingFuncName: context.enclosingFuncName,
    enclosingFuncLoc: context.enclosingFuncLoc,
    insideNestedClass: context.insideNestedClass,
    shadowedReceivers,
    definiteLocals: definiteLocals ?? context.definiteLocals,
    paramNames: context.paramNames,
    localAndParamNames: context.localAndParamNames,
    localProxyAliases: localProxyAliases ?? context.localProxyAliases,
    seededProxyRoots: context.seededProxyRoots,
    sourceLinesCache: context.sourceLinesCache,
    parentContext: context.parentContext,
  }
}

/**
 * Returns child statement arrays for compound control-flow AST nodes.
 * @param node Candidate AST node
 * @returns {any[]} Child statement nodes
 */
function getCompoundChildren(node: any): any[] {
  const out: any[] = []
  if (Array.isArray(node.body)) out.push(...node.body)
  else if (node.body && typeof node.body === 'object') out.push(node.body)
  if (node.consequent) out.push(node.consequent)
  const alt = node.alternative ?? node.alternate
  if (alt) out.push(alt)
  if (node.block) out.push(node.block)
  if (Array.isArray(node.handlers)) out.push(...node.handlers)
  if (node.finalizer) out.push(node.finalizer)
  return out
}

/**
 * Records statically bound local names contributed by a single non-function statement.
 * Skips local `from connexion import request` imports so they are not pre-shadowed as locals.
 * @param stmt Statement AST node
 * @param paramNames Handler parameter names
 * @param localNames Output set of local names
 * @returns {void}
 */
function recordLocalBindingNames(stmt: any, paramNames: Set<string>, localNames: Set<string>): void {
  if (stmt.type === 'FunctionDefinition') {
    if (typeof stmt.id?.name === 'string' && !paramNames.has(stmt.id.name)) localNames.add(stmt.id.name)
    return
  }
  if (extractLocalRequestImport(stmt)) return
  for (const bound of getReboundNames(stmt)) {
    if (!bound.includes('.') && !paramNames.has(bound)) localNames.add(bound)
  }
}

/**
 * Collects statically bound local names in a function body, excluding bare annotations, params, and proxy imports.
 * @param stmts Statement list inside a function body
 * @param paramNames Function parameter names
 * @param localNames Output set of local binding names
 * @param depth Current traversal depth
 * @returns {void}
 */
function collectLocalBindingNames(
  stmts: any[],
  paramNames: Set<string>,
  localNames: Set<string>,
  depth: number = 0
): void {
  if (depth > MAX_CONTEXT_WALK_DEPTH || !Array.isArray(stmts)) return
  for (const stmt of stmts) {
    if (!stmt || typeof stmt !== 'object' || stmt.type === 'ClassDefinition') continue
    recordLocalBindingNames(stmt, paramNames, localNames)
    if (stmt.type === 'FunctionDefinition') continue
    const nested = getCompoundChildren(stmt)
    if (nested.length > 0) collectLocalBindingNames(nested, paramNames, localNames, depth + 1)
  }
}

/**
 * Builds the initial enclosing context for a FunctionDefinition node.
 * @param node FunctionDefinition AST node
 * @param parentContext Outer enclosing context
 * @returns {ConnexionNodeEnclosingContext} Function enclosing context
 */
function buildFunctionContext(node: any, parentContext: ConnexionNodeEnclosingContext): ConnexionNodeEnclosingContext {
  const paramNames = new Set<string>()
  for (const p of Array.isArray(node.parameters) ? node.parameters : []) {
    const name = getParamName(p)
    if (name) paramNames.add(name)
  }
  const localNames = new Set<string>()
  const bodyStmts = Array.isArray(node.body) ? node.body : node.body?.body
  if (Array.isArray(bodyStmts)) collectLocalBindingNames(bodyStmts, paramNames, localNames)
  const seededAliases = new Map<string, string>()
  for (const root of parentContext.seededProxyRoots ?? []) {
    if (!paramNames.has(root.split('.')[0]) && !localNames.has(root.split('.')[0])) {
      seededAliases.set(root, root)
    }
  }
  return {
    enclosingFuncName: node.id?.name,
    enclosingFuncLoc: node.loc as ConnexionLoc | undefined,
    insideNestedClass: false,
    shadowedReceivers: localNames,
    definiteLocals: new Set(paramNames),
    paramNames,
    localAndParamNames: new Set<string>([...paramNames, ...localNames]),
    localProxyAliases: seededAliases,
    seededProxyRoots: parentContext.seededProxyRoots,
    sourceLinesCache: parentContext.sourceLinesCache,
    parentContext: parentContext.enclosingFuncName ? parentContext : undefined,
  }
}

/**
 * Computes the child enclosing context when descending into a function, class, or lambda node.
 * @param node Current AST node
 * @param context Active enclosing context
 * @returns {ConnexionNodeEnclosingContext} Updated context for child nodes
 */
function computeNextContext(node: any, context: ConnexionNodeEnclosingContext): ConnexionNodeEnclosingContext {
  if (node.type === 'FunctionDefinition') return buildFunctionContext(node, context)
  if (node.type === 'ClassDefinition') return { ...context, insideNestedClass: true }
  if (node.type === 'Lambda' || node.type === 'LambdaExpression') {
    const shadowedReceivers = new Set(context.shadowedReceivers)
    for (const p of Array.isArray(node.parameters) ? node.parameters : []) {
      const name = getParamName(p)
      if (name) shadowedReceivers.add(name)
    }
    return withContextState(context, shadowedReceivers)
  }
  return context
}

/**
 * Checks whether a branch unconditionally exits via return or raise.
 * @param node Statement or block node
 * @returns {boolean} True when branch unconditionally exits
 */
function isAlwaysExitingBranch(node: any): boolean {
  return extractBlockStmts(node).some((s: any) => s?.type === 'ReturnStatement' || s?.type === 'ThrowStatement')
}

const NON_THROWING_BINARY_OPS = new Set<string>([
  '&&',
  '||',
  'and',
  'or',
  '==',
  '!=',
  '===',
  '!==',
  'is',
  'is not',
  'instanceof',
  '!instanceof',
])
const NON_THROWING_UNARY_OPS = new Set<string>(['!', 'not'])

/**
 * Returns direct sub-expressions for compound non-throwing expression forms, or null if the node may raise directly.
 * Arithmetic, ordering, bitwise, and membership operators may raise TypeError/ZeroDivisionError/OverflowError.
 * @param expr Expression AST node
 * @returns {any[] | null} Sub-expression list, or null when the node itself may raise
 */
function getCompoundExprChildren(expr: any): any[] | null {
  if (expr.type === 'UnaryExpression') {
    return typeof expr.operator === 'string' && NON_THROWING_UNARY_OPS.has(expr.operator) ? [expr.argument] : null
  }
  if (expr.type === 'BinaryExpression') {
    return typeof expr.operator === 'string' && NON_THROWING_BINARY_OPS.has(expr.operator)
      ? [expr.left, expr.right]
      : null
  }
  if (expr.type === 'ConditionalExpression') return [expr.test, expr.consequent, expr.alternative ?? expr.alternate]
  if (Array.isArray(expr.elements)) return expr.elements
  return null
}

/**
 * Recursively checks whether an expression node may raise an exception at runtime.
 * Returns false for literals, non-throwing Python literal names, and definite locals.
 * @param expr Expression AST node
 * @param definiteLocals Identifiers guaranteed bound before evaluating `expr`
 * @param depth Current recursion depth
 * @param visited Cycle guard set
 * @returns {boolean} True when evaluating `expr` may raise
 */
function exprMayThrow(
  expr: any,
  definiteLocals: Set<string>,
  depth: number = 0,
  visited: Set<object> = new Set()
): boolean {
  if (!expr || typeof expr !== 'object' || depth > MAX_CONTEXT_WALK_DEPTH || visited.has(expr)) return false
  visited.add(expr)
  if (expr.type === 'Literal' || expr.type === 'Noop') return false
  if (expr.type === 'Identifier') return !isSimpleNonThrowingRhs(expr, definiteLocals)
  const children = getCompoundExprChildren(expr)
  if (!children) return true
  return children.some((el: any) => exprMayThrow(el, definiteLocals, depth + 1, visited))
}

/**
 * Indexes an IfStatement and joins the post-branch enclosing contexts.
 * Records a throw snapshot when the condition expression itself may raise inside a `try`.
 * @param node IfStatement AST node
 * @param context Pre-if context
 * @param depth Current recursion depth
 * @param recurse Recursive indexer callback
 * @param throwStack Active stack of enclosing try snapshot frames
 * @returns {ConnexionNodeEnclosingContext} Joined context after if/else
 */
function indexIfStatement(
  node: any,
  context: ConnexionNodeEnclosingContext,
  depth: number,
  recurse: (child: any, nextCtx: ConnexionNodeEnclosingContext, nextDepth: number) => ConnexionNodeEnclosingContext,
  throwStack: ThrowSnapshotStack
): ConnexionNodeEnclosingContext {
  const activeSnap = throwStack[throwStack.length - 1]
  if (activeSnap && exprMayThrow(node.test, context.definiteLocals ?? new Set())) {
    activeSnap.throwContexts.push(context)
  }
  recurse(node.test, context, depth + 1)
  const altNode = node.alternative ?? node.alternate
  const thenCtx = node.consequent ? recurse(node.consequent, context, depth + 1) : context
  const elseCtx = altNode ? recurse(altNode, context, depth + 1) : context
  const thenExits = isAlwaysExitingBranch(node.consequent)
  const elseExits = altNode ? isAlwaysExitingBranch(altNode) : false
  if (thenExits && !elseExits) return elseCtx
  if (elseExits && !thenExits) return thenCtx
  return withContextState(
    context,
    intersectSets(thenCtx.shadowedReceivers, elseCtx.shadowedReceivers),
    undefined,
    unionAliasMaps([thenCtx.localProxyAliases, elseCtx.localProxyAliases])
  )
}

/**
 * Evaluates exception handlers for a TryStatement when the try body can throw.
 * Preserves both definite shadowed sets and may-reachability proxy aliases from throw snapshots.
 * @param node TryStatement AST node
 * @param context Pre-try context
 * @param throwContexts Intermediate contexts recorded before throwing statements
 * @param definiteLocals Definitely bound identifiers before try
 * @param depth Current recursion depth
 * @param recurse Recursive indexer callback
 * @returns {ConnexionNodeEnclosingContext[]} Non-exiting handler continuation contexts
 */
function evaluateTryHandlers(
  node: any,
  context: ConnexionNodeEnclosingContext,
  throwContexts: ConnexionNodeEnclosingContext[],
  definiteLocals: Set<string>,
  depth: number,
  recurse: (child: any, nextCtx: ConnexionNodeEnclosingContext, nextDepth: number) => ConnexionNodeEnclosingContext
): ConnexionNodeEnclosingContext[] {
  if (throwContexts.length === 0) return []
  const out: ConnexionNodeEnclosingContext[] = []
  const handlerCtx = withContextState(
    context,
    intersectAllSets(throwContexts.map((c) => c.shadowedReceivers)),
    definiteLocals,
    unionAliasMaps(throwContexts.map((c) => c.localProxyAliases))
  )
  for (const h of getTryHandlerList(node)) {
    const hBody = h?.body ?? h
    const hCtx = recurse(hBody, handlerCtx, depth + 1)
    if (!isAlwaysExitingBranch(hBody)) out.push(hCtx)
  }
  return out
}

/**
 * Advances a normal-continuation context across `finalizer` statements WITHOUT overwriting
 * `nodeContextMap` entries recorded during the full `finallyEntryCtx` indexing pass.
 * @param finalizer Finalizer block node
 * @param baseCtx Normal continuation context entering `finally`
 * @param depth Current recursion depth
 * @param throwStack Active stack of enclosing try snapshot frames
 * @param walkFn Node context traversal function
 * @returns {ConnexionNodeEnclosingContext} Updated post-finally normal continuation context
 */
function advanceFinalizerNormalCtx(
  finalizer: any,
  baseCtx: ConnexionNodeEnclosingContext,
  depth: number,
  throwStack: ThrowSnapshotStack,
  walkFn: (
    n: any,
    c: ConnexionNodeEnclosingContext,
    m: WeakMap<object, ConnexionNodeEnclosingContext>,
    t: WeakSet<object>,
    d: number,
    ts: ThrowSnapshotStack
  ) => ConnexionNodeEnclosingContext
): ConnexionNodeEnclosingContext {
  const scratchMap = new WeakMap<object, ConnexionNodeEnclosingContext>()
  const scratchTargets = new WeakSet<object>()
  return walkFn(finalizer, baseCtx, scratchMap, scratchTargets, depth + 1, throwStack)
}

/**
 * Loads and caches source lines for `sourceFile` from `cache`, returning null on missing/unreadable files.
 * @param sourceFile Absolute source file path
 * @param cache Per-analysis source line cache
 * @returns {string[] | null} Source lines array or null
 */
function getSourceLinesForFile(
  sourceFile: string | undefined,
  cache: Map<string, string[] | null> | undefined
): string[] | null {
  if (!sourceFile || !cache) return null
  if (cache.has(sourceFile)) return cache.get(sourceFile) ?? null
  try {
    const lines = fs.readFileSync(sourceFile, 'utf8').split(/\r?\n/)
    cache.set(sourceFile, lines)
    return lines
  } catch {
    cache.set(sourceFile, null)
    return null
  }
}

/**
 * Parses a Python `except` header from source text because uast4py drops `node.type` when no `as` binding is used
 * and places the exception type inside `param.init` when an `as` binding is present.
 * Conservatively returns non-catch-all with empty types if source text is unavailable.
 * @param handler CatchClause AST node
 * @param cache Per-analysis source line cache
 * @returns {{ isCatchAll: boolean; types: Set<string> }} Parsed catch-all flag and caught exception class names
 */
function parseExceptHeader(
  handler: any,
  cache: Map<string, string[] | null> | undefined
): { isCatchAll: boolean; types: Set<string> } {
  const empty = { isCatchAll: false, types: new Set<string>() }
  const lineNo = handler?.loc?.start?.line
  const lines = getSourceLinesForFile(handler?.loc?.sourcefile, cache)
  if (!lines || typeof lineNo !== 'number' || lineNo < 1 || lineNo > lines.length) return empty
  const raw = lines[lineNo - 1].replace(/#.*$/, '')
  if (/^\s*except\s*:/.test(raw)) return { isCatchAll: true, types: new Set<string>() }
  const m = raw.match(/^\s*except\s+([^:]+):/)
  if (!m) return empty
  const spec = m[1].replace(/\bas\s+[A-Za-z_][A-Za-z0-9_]*\s*$/, '').trim()
  const names = spec.match(/[A-Za-z_][A-Za-z0-9_.]*/g) ?? []
  const types = new Set<string>()
  let isCatchAll = false
  for (const n of names) {
    const leaf = n.includes('.') ? n.slice(n.lastIndexOf('.') + 1) : n
    if (leaf === 'Exception' || leaf === 'BaseException') isCatchAll = true
    types.add(leaf)
  }
  return { isCatchAll, types }
}

/**
 * Extracts the statically raised exception class name from an explicit `ThrowStatement`.
 * Returns null if any constructor argument may raise before the exception is constructed.
 * @param stmt Candidate statement AST node
 * @param definiteLocals Definitely bound identifiers before `stmt`
 * @returns {string | null} Exception class name or null if dynamic/potentially throwing
 */
function getStaticRaisedType(stmt: any, definiteLocals: Set<string>): string | null {
  if (stmt?.type !== 'ThrowStatement' || !stmt.argument || typeof stmt.argument !== 'object') return null
  const arg = stmt.argument
  if (arg.type === 'Identifier' && typeof arg.name === 'string') return arg.name
  if (arg.type === 'CallExpression' && arg.callee?.type === 'Identifier' && typeof arg.callee.name === 'string') {
    const ctorArgs = Array.isArray(arg.arguments) ? arg.arguments : []
    if (ctorArgs.some((a: any) => exprMayThrow(a, definiteLocals))) return null
    return arg.callee.name
  }
  return null
}

/**
 * Checks whether a simple assignment copies a seeded module-level trusted request proxy root without calling code.
 * @param stmt Candidate statement AST node
 * @param seededProxyRoots Trusted module-level request proxy roots
 * @returns {boolean} True when stmt is a plain alias copy from a seeded proxy root
 */
function isSeededProxyAliasCopy(stmt: any, seededProxyRoots: Set<string> | undefined): boolean {
  if (!seededProxyRoots) return false
  const expr = stmt?.type === 'ExpressionStatement' ? stmt.expression : stmt
  const rhs = expr?.type === 'AssignmentExpression' ? expr.right : expr?.init
  const lhs = expr?.type === 'AssignmentExpression' ? expr.left : expr?.id
  if (lhs?.type !== 'Identifier' || rhs?.type !== 'Identifier') return false
  return typeof rhs.name === 'string' && seededProxyRoots.has(rhs.name)
}

const MAX_CONSUMPTION_DEPTH = 12

interface ConsumptionScanResult {
  ok: boolean
  sawMatchedRaise: boolean
}

const UNCONSUMED_COMPOUND_TYPES = new Set<string>([
  'TryStatement',
  'WhileStatement',
  'ForStatement',
  'RangeStatement',
  'WithStatement',
  'SwitchStatement',
])

/**
 * Inspects a single statement to determine whether any exception it raises is guaranteed caught by `caughtTypes`.
 * Allows deterministic `IfStatement` and `ScopedStatement` recursion; rejects other compound statements.
 * @param stmt Candidate statement AST node
 * @param caughtTypes Union of exception class names caught by typed handlers
 * @param context Pre-try enclosing context
 * @param curDefinite Definitely bound identifiers before `stmt`
 * @param depth Current recursion depth
 * @param recurse Recursive statement-list inspector
 * @returns {ConsumptionScanResult} Whether exceptions remain contained and whether a matched raise was seen
 */
function inspectSingleStmtForConsumption(
  stmt: any,
  caughtTypes: Set<string>,
  context: ConnexionNodeEnclosingContext,
  curDefinite: Set<string>,
  depth: number,
  recurse: (stmts: any[], def: Set<string>, d: number) => ConsumptionScanResult
): ConsumptionScanResult {
  if (UNCONSUMED_COMPOUND_TYPES.has(stmt?.type)) return { ok: false, sawMatchedRaise: false }
  if (stmt?.type === 'ScopedStatement') return recurse(extractBlockStmts(stmt), curDefinite, depth + 1)
  if (stmt?.type === 'IfStatement') {
    if (exprMayThrow(stmt.test, curDefinite)) return { ok: false, sawMatchedRaise: false }
    const cons = recurse(extractBlockStmts(stmt.consequent), new Set(curDefinite), depth + 1)
    if (!cons.ok) return { ok: false, sawMatchedRaise: false }
    const altNode = stmt.alternative ?? stmt.alternate
    const alt = altNode
      ? recurse(extractBlockStmts(altNode), new Set(curDefinite), depth + 1)
      : { ok: true, sawMatchedRaise: false }
    return { ok: alt.ok, sawMatchedRaise: cons.sawMatchedRaise || alt.sawMatchedRaise }
  }
  if (stmt?.type === 'ThrowStatement') {
    const raised = getStaticRaisedType(stmt, curDefinite)
    const matched = Boolean(raised && caughtTypes.has(raised))
    return { ok: matched, sawMatchedRaise: matched }
  }
  const mayThrow = stmtMayThrow(stmt, curDefinite) && !isSeededProxyAliasCopy(stmt, context.seededProxyRoots)
  return { ok: !mayThrow, sawMatchedRaise: false }
}

/**
 * Recursively checks a statement list (up to `MAX_CONSUMPTION_DEPTH`) for guaranteed exception consumption.
 * @param stmts Statement list to inspect
 * @param caughtTypes Union of exception class names caught by typed handlers
 * @param context Pre-try enclosing context
 * @param definiteLocals Definitely bound identifiers before `stmts`
 * @param depth Current recursion depth
 * @returns {ConsumptionScanResult} Whether all exceptions are consumed and whether a matched raise was seen
 */
function inspectStmtsForConsumption(
  stmts: any[],
  caughtTypes: Set<string>,
  context: ConnexionNodeEnclosingContext,
  definiteLocals: Set<string>,
  depth: number = 0
): ConsumptionScanResult {
  if (depth > MAX_CONSUMPTION_DEPTH) return { ok: false, sawMatchedRaise: false }
  let curDefinite = new Set(definiteLocals)
  let sawMatchedRaise = false
  const recurse = (sub: any[], def: Set<string>, d: number): ConsumptionScanResult =>
    inspectStmtsForConsumption(sub, caughtTypes, context, def, d)
  for (const stmt of stmts) {
    const res = inspectSingleStmtForConsumption(stmt, caughtTypes, context, curDefinite, depth, recurse)
    if (!res.ok) return { ok: false, sawMatchedRaise: false }
    if (res.sawMatchedRaise) sawMatchedRaise = true
    curDefinite = applyDefiniteBindings([stmt], curDefinite)
  }
  return { ok: true, sawMatchedRaise }
}

/**
 * Collects caught exception types across `handlers`, or returns null when any handler is a catch-all.
 * @param handlers Exception handler AST nodes
 * @param cache Per-analysis source line cache
 * @returns {Set<string> | null} Union of caught type names, or null for catch-all
 */
function collectCaughtExceptionTypes(
  handlers: any[],
  cache: Map<string, string[] | null> | undefined
): Set<string> | null {
  const caughtTypes = new Set<string>()
  for (const h of handlers) {
    const parsed = parseExceptHeader(h, cache)
    if (parsed.isCatchAll) return null
    for (const t of parsed.types) caughtTypes.add(t)
  }
  return caughtTypes
}

/**
 * Determines whether all exceptions that can be raised by `tryBodyStmts` are guaranteed consumed by `handlers`.
 * Returns true if any handler is a catch-all (`except:`, `except Exception:`, `except BaseException:`),
 * or when every throwing statement in the body (including deterministic `if` branches) is a matched `raise`.
 * @param tryBodyStmts Statements inside the protected `try` body
 * @param handlers Exception handler AST nodes
 * @param context Pre-try enclosing context
 * @param definiteLocals Identifiers guaranteed bound before the try block
 * @returns {boolean} True when protected-body exceptions cannot escape these handlers
 */
function areBodyExceptionsConsumed(
  tryBodyStmts: any[],
  handlers: any[],
  context: ConnexionNodeEnclosingContext,
  definiteLocals: Set<string>
): boolean {
  const caughtTypes = collectCaughtExceptionTypes(handlers, context.sourceLinesCache)
  if (caughtTypes === null) return true
  if (caughtTypes.size === 0) return false
  const res = inspectStmtsForConsumption(tryBodyStmts, caughtTypes, context, definiteLocals)
  return res.ok && res.sawMatchedRaise
}

/**
 * Advances a context array through a `finally` block into `dest` unless the finalizer unconditionally exits.
 * @param arr Contexts entering the finalizer
 * @param dest Target outer snapshot array
 * @param finalizer Finalizer block node
 * @param context Base enclosing context
 * @param postDefinite Definitely bound identifiers after try
 * @param depth Current recursion depth
 * @param walkFn Node context traversal function
 * @returns {void}
 */
function advanceContextsThroughFinalizer(
  arr: ConnexionNodeEnclosingContext[],
  dest: ConnexionNodeEnclosingContext[],
  finalizer: any,
  context: ConnexionNodeEnclosingContext,
  postDefinite: Set<string>,
  depth: number,
  walkFn: (
    n: any,
    c: ConnexionNodeEnclosingContext,
    m: WeakMap<object, ConnexionNodeEnclosingContext>,
    t: WeakSet<object>,
    d: number,
    ts: ThrowSnapshotStack
  ) => ConnexionNodeEnclosingContext
): void {
  if (arr.length === 0) return
  const merged = withContextState(
    context,
    intersectAllSets(arr.map((c) => c.shadowedReceivers)),
    postDefinite,
    unionAliasMaps(arr.map((c) => c.localProxyAliases))
  )
  const finSnap: TrySnapshotFrame = { throwContexts: [], earlyReturnContexts: [] }
  const after = advanceFinalizerNormalCtx(finalizer, merged, depth, [finSnap], walkFn)
  if (!isAlwaysExitingBranch(finalizer)) dest.push(after)
}

/**
 * Forwards escaping throw and early-return proxy contexts from an inner `try` to its enclosing `TrySnapshotFrame`.
 * Advances through `finalizer` when present so finalizer overwrites and new aliases are preserved.
 * @param node TryStatement AST node
 * @param hasFinalizer True when `node.finalizer` contains at least one statement
 * @param escapingThrows Escaping throw contexts (excluding catch-all-consumed body throws)
 * @param escapingReturns Escaping early-return contexts from body and handlers
 * @param outerSnap Enclosing try snapshot frame if any
 * @param context Pre-try enclosing context
 * @param postDefinite Definitely bound identifiers after try
 * @param depth Current recursion depth
 * @param walkFn Node context traversal function
 * @returns {void}
 */
function forwardEscapingProxyContexts(
  node: any,
  hasFinalizer: boolean,
  escapingThrows: ConnexionNodeEnclosingContext[],
  escapingReturns: ConnexionNodeEnclosingContext[],
  outerSnap: TrySnapshotFrame | undefined,
  context: ConnexionNodeEnclosingContext,
  postDefinite: Set<string>,
  depth: number,
  walkFn: (
    n: any,
    c: ConnexionNodeEnclosingContext,
    m: WeakMap<object, ConnexionNodeEnclosingContext>,
    t: WeakSet<object>,
    d: number,
    ts: ThrowSnapshotStack
  ) => ConnexionNodeEnclosingContext
): void {
  if (!outerSnap) return
  if (!hasFinalizer) {
    outerSnap.throwContexts.push(...escapingThrows)
    outerSnap.earlyReturnContexts.push(...escapingReturns)
    return
  }
  advanceContextsThroughFinalizer(
    escapingThrows,
    outerSnap.throwContexts,
    node.finalizer,
    context,
    postDefinite,
    depth,
    walkFn
  )
  advanceContextsThroughFinalizer(
    escapingReturns,
    outerSnap.earlyReturnContexts,
    node.finalizer,
    context,
    postDefinite,
    depth,
    walkFn
  )
}

/**
 * Indexes a TryStatement with nested intermediate throw snapshots AND early-return snapshots.
 * Indexes statements INSIDE `finally` with `finallyEntryCtx` (normal + throw + earlyReturn),
 * while separately advancing `postTryCtx` (normal branches only) through `finally` so uncaught
 * exceptions never leak into code AFTER `try/finally`.
 * Note: local uast4py omits Python `try ... else:` blocks from TryStatement AST nodes.
 * @param node TryStatement AST node
 * @param context Pre-try context
 * @param depth Current recursion depth
 * @param recurse Recursive indexer callback
 * @param definiteLocals Definitely bound identifiers before try
 * @param throwStack Active stack of enclosing try snapshot frames
 * @param walkFn Node context traversal function used for scratch finalizer replay
 * @returns {ConnexionNodeEnclosingContext} Normal continuation context after try/except/finally
 */
function indexTryStatement(
  node: any,
  context: ConnexionNodeEnclosingContext,
  depth: number,
  recurse: (child: any, nextCtx: ConnexionNodeEnclosingContext, nextDepth: number) => ConnexionNodeEnclosingContext,
  definiteLocals: Set<string>,
  throwStack: ThrowSnapshotStack,
  walkFn: (
    n: any,
    c: ConnexionNodeEnclosingContext,
    m: WeakMap<object, ConnexionNodeEnclosingContext>,
    t: WeakSet<object>,
    d: number,
    ts: ThrowSnapshotStack
  ) => ConnexionNodeEnclosingContext
): ConnexionNodeEnclosingContext {
  let seqCtx = withContextState(context, context.shadowedReceivers, definiteLocals)
  let seqDefinite = new Set(definiteLocals)
  const snapFrame: TrySnapshotFrame = { throwContexts: [], earlyReturnContexts: [] }
  throwStack.push(snapFrame)
  try {
    for (const stmt of extractBlockStmts(node.block ?? node.body)) {
      seqCtx = recurse([stmt], withContextState(seqCtx, seqCtx.shadowedReceivers, seqDefinite), depth + 1)
      seqDefinite = applyDefiniteBindings([stmt], seqDefinite)
    }
  } finally {
    throwStack.pop()
  }
  const normalBranches: ConnexionNodeEnclosingContext[] = []
  if (!isAlwaysExitingBranch(node.block ?? node.body)) normalBranches.push(seqCtx)
  const handlerSnapFrame: TrySnapshotFrame = { throwContexts: [], earlyReturnContexts: [] }
  throwStack.push(handlerSnapFrame)
  try {
    normalBranches.push(...evaluateTryHandlers(node, context, snapFrame.throwContexts, definiteLocals, depth, recurse))
  } finally {
    throwStack.pop()
  }
  const normalShadowed =
    normalBranches.length > 0
      ? intersectAllSets(normalBranches.map((b) => b.shadowedReceivers))
      : seqCtx.shadowedReceivers
  const normalAliases =
    normalBranches.length > 0
      ? unionAliasMaps(normalBranches.map((b) => b.localProxyAliases))
      : seqCtx.localProxyAliases
  const postDefinite = applyDefiniteBindings([node], definiteLocals)
  const tryBodyStmts = extractBlockStmts(node.block ?? node.body)
  const bodyExceptionsConsumed = areBodyExceptionsConsumed(
    tryBodyStmts,
    getTryHandlerList(node),
    context,
    definiteLocals
  )
  const escapingThrows = bodyExceptionsConsumed
    ? handlerSnapFrame.throwContexts
    : [...snapFrame.throwContexts, ...handlerSnapFrame.throwContexts]
  const escapingReturns = [...snapFrame.earlyReturnContexts, ...handlerSnapFrame.earlyReturnContexts]
  const hasFinalizer = Boolean(node.finalizer && extractBlockStmts(node.finalizer).length > 0)
  const finOwnSnap: TrySnapshotFrame = { throwContexts: [], earlyReturnContexts: [] }
  if (hasFinalizer) {
    const allFinEntry = [...normalBranches, ...escapingThrows, ...escapingReturns]
    const finallyEntryCtx = withContextState(
      context,
      intersectAllSets(allFinEntry.map((c) => c.shadowedReceivers)),
      postDefinite,
      unionAliasMaps(allFinEntry.map((c) => c.localProxyAliases))
    )
    const savedThrowStack = throwStack.splice(0, throwStack.length)
    throwStack.push(finOwnSnap)
    try {
      recurse(node.finalizer, finallyEntryCtx, depth + 1)
    } finally {
      throwStack.splice(0, throwStack.length, ...savedThrowStack)
    }
  }
  const outerSnap = throwStack[throwStack.length - 1]
  if (outerSnap && hasFinalizer) {
    outerSnap.throwContexts.push(...finOwnSnap.throwContexts)
    outerSnap.earlyReturnContexts.push(...finOwnSnap.earlyReturnContexts)
  }
  forwardEscapingProxyContexts(
    node,
    hasFinalizer,
    escapingThrows,
    escapingReturns,
    outerSnap,
    context,
    postDefinite,
    depth,
    walkFn
  )
  if (!hasFinalizer) return withContextState(context, normalShadowed, postDefinite, normalAliases)
  const postTryCtx = withContextState(context, normalShadowed, postDefinite, normalAliases)
  const normalAfter = advanceFinalizerNormalCtx(node.finalizer, postTryCtx, depth, [], walkFn)
  return withContextState(context, normalAfter.shadowedReceivers, postDefinite, normalAfter.localProxyAliases)
}

/**
 * Checks whether an assignment RHS resolves to a live, unshadowed Connexion request proxy alias.
 * @param rhsPath Dotted RHS receiver path
 * @param ctx Current enclosing context
 * @param aliases Active local proxy alias map
 * @returns {boolean} True when RHS references a trusted request proxy
 */
function isLiveProxyRhs(
  rhsPath: string | null,
  ctx: ConnexionNodeEnclosingContext,
  aliases: Map<string, string>
): boolean {
  if (!rhsPath || ctx.shadowedReceivers.has(rhsPath)) return false
  const rhsRoot = rhsPath.split('.')[0]
  if (rhsRoot && ctx.paramNames?.has(rhsRoot)) return false
  return aliases.has(rhsPath) || Boolean(ctx.seededProxyRoots?.has(rhsPath))
}

/**
 * Updates `shadowedReceivers` and `localProxyAliases` for one sequential statement,
 * honoring RHS-before-LHS resolution for proxy aliasing and re-imports.
 * @param item Statement AST node
 * @param ctx Current context
 * @param definiteLocals Current definite locals
 * @returns {{ ctx: ConnexionNodeEnclosingContext; definite: Set<string> }} Updated context and definite locals
 */
function applySequentialBindingUpdate(
  item: any,
  ctx: ConnexionNodeEnclosingContext,
  definiteLocals: Set<string>
): { ctx: ConnexionNodeEnclosingContext; definite: Set<string> } {
  const localImport = extractLocalRequestImport(item)
  if (localImport) {
    const nextShadowed = new Set(ctx.shadowedReceivers)
    nextShadowed.delete(localImport.localName)
    const nextAliases = new Map(ctx.localProxyAliases ?? [])
    nextAliases.set(localImport.localName, localImport.target)
    return { ctx: withContextState(ctx, nextShadowed, definiteLocals, nextAliases), definite: definiteLocals }
  }
  const reboundNames = getReboundNames(item)
  if (reboundNames.length === 0) return { ctx, definite: definiteLocals }
  const expr = item.type === 'ExpressionStatement' ? item.expression : item
  const rhsPath = getDottedReceiverPath(expr?.type === 'AssignmentExpression' ? expr.right : expr?.init)
  const nextDef = new Set(definiteLocals)
  const nextShadowed = new Set(ctx.shadowedReceivers)
  const nextAliases = new Map(ctx.localProxyAliases ?? [])
  const rhsIsProxy = isLiveProxyRhs(rhsPath, ctx, nextAliases)
  for (const r of reboundNames) {
    if (rhsIsProxy && rhsPath) {
      nextAliases.set(r, nextAliases.get(rhsPath) ?? rhsPath)
      nextShadowed.delete(r)
    } else {
      nextAliases.delete(r)
      nextShadowed.add(r)
    }
    if (!r.includes('.')) nextDef.add(r)
  }
  return { ctx: withContextState(ctx, nextShadowed, nextDef, nextAliases), definite: nextDef }
}

/**
 * Advances context and definite locals across one sequential statement.
 * @param item Statement AST node
 * @param seqContext Active context
 * @param definiteLocals Active definite local set
 * @param depth Current recursion depth
 * @param recurse Recursive indexer callback
 * @param throwStack Active stack of enclosing try throw-snapshot collectors
 * @param walkFn Node context traversal function for scratch finalizer replay
 * @returns {{ ctx: ConnexionNodeEnclosingContext; definite: Set<string> }} Updated state
 */
function stepStatementItem(
  item: any,
  seqContext: ConnexionNodeEnclosingContext,
  definiteLocals: Set<string>,
  depth: number,
  recurse: (child: any, nextCtx: ConnexionNodeEnclosingContext, nextDepth: number) => ConnexionNodeEnclosingContext,
  throwStack: ThrowSnapshotStack,
  walkFn: (
    n: any,
    c: ConnexionNodeEnclosingContext,
    m: WeakMap<object, ConnexionNodeEnclosingContext>,
    t: WeakSet<object>,
    d: number,
    ts: ThrowSnapshotStack
  ) => ConnexionNodeEnclosingContext
): { ctx: ConnexionNodeEnclosingContext; definite: Set<string> } {
  const trackBindings = Boolean(seqContext.enclosingFuncName) && !seqContext.insideNestedClass
  const ctxWithDef = withContextState(seqContext, seqContext.shadowedReceivers, definiteLocals)
  const activeSnap = throwStack[throwStack.length - 1]
  if (activeSnap) {
    if (item?.type === 'ReturnStatement') activeSnap.earlyReturnContexts.push(ctxWithDef)
    if (stmtMayThrow(item, definiteLocals)) activeSnap.throwContexts.push(ctxWithDef)
  }
  if (trackBindings && item?.type === 'IfStatement') {
    const nextDef = applyDefiniteBindings([item], definiteLocals)
    const joined = indexIfStatement(item, ctxWithDef, depth + 1, recurse, throwStack)
    return {
      ctx: withContextState(joined, joined.shadowedReceivers, nextDef, joined.localProxyAliases),
      definite: nextDef,
    }
  }
  if (trackBindings && item?.type === 'TryStatement') {
    const nextDef = applyDefiniteBindings([item], definiteLocals)
    return {
      ctx: indexTryStatement(item, ctxWithDef, depth + 1, recurse, definiteLocals, throwStack, walkFn),
      definite: nextDef,
    }
  }
  recurse(item, ctxWithDef, depth + 1)
  if (!trackBindings) return { ctx: ctxWithDef, definite: definiteLocals }
  return applySequentialBindingUpdate(item, ctxWithDef, definiteLocals)
}

/**
 * Indexes a sequential statement list, propagating reassignments and branch merges.
 * @param items Statement array
 * @param context Base context
 * @param depth Current recursion depth
 * @param recurse Recursive indexer callback
 * @param throwStack Active stack of enclosing try throw-snapshot collectors
 * @param walkFn Node context traversal function for scratch finalizer replay
 * @returns {ConnexionNodeEnclosingContext} Resulting context after the list
 */
function indexStatementList(
  items: any[],
  context: ConnexionNodeEnclosingContext,
  depth: number,
  recurse: (child: any, nextCtx: ConnexionNodeEnclosingContext, nextDepth: number) => ConnexionNodeEnclosingContext,
  throwStack: ThrowSnapshotStack,
  walkFn: (
    n: any,
    c: ConnexionNodeEnclosingContext,
    m: WeakMap<object, ConnexionNodeEnclosingContext>,
    t: WeakSet<object>,
    d: number,
    ts: ThrowSnapshotStack
  ) => ConnexionNodeEnclosingContext
): ConnexionNodeEnclosingContext {
  let seqContext = context
  let definiteLocals = new Set(context.definiteLocals ?? [])
  for (const item of items) {
    const next = stepStatementItem(item, seqContext, definiteLocals, depth, recurse, throwStack, walkFn)
    seqContext = next.ctx
    definiteLocals = next.definite
  }
  return seqContext
}

/**
 * Records direct Identifier assignment LHS targets so reassigning a parameter never re-taints the LHS.
 * @param node Candidate AST node
 * @param targets Output WeakSet of LHS Identifier nodes
 * @returns {void}
 */
function recordAssignmentTarget(node: any, targets: WeakSet<object>): void {
  if (node.type === 'AssignmentExpression' && node.left?.type === 'Identifier') targets.add(node.left)
  else if (node.type === 'VariableDeclaration' && node.init && node.id?.type === 'Identifier') targets.add(node.id)
}

/**
 * Traverses child properties of a general AST node during context indexing.
 * @param node Current AST node
 * @param nextContext Context propagated to children
 * @param depth Current recursion depth
 * @param recurse Recursive indexer callback
 * @returns {void}
 */
function indexGenericChildren(
  node: any,
  nextContext: ConnexionNodeEnclosingContext,
  depth: number,
  recurse: (child: any, nextCtx: ConnexionNodeEnclosingContext, nextDepth: number) => ConnexionNodeEnclosingContext
): void {
  for (const [key, value] of Object.entries(node)) {
    if (key === 'loc' || key === '_meta' || key === 'parent') continue
    if (value && typeof value === 'object') recurse(value, nextContext, depth + 1)
  }
}

/**
 * Indexes AST nodes to their enclosing function context, class boundary, and shadowed receivers.
 * @param node Current AST node
 * @param context Active enclosing context
 * @param map WeakMap from AST node to enclosing context
 * @param assignTargets WeakSet of LHS Identifier targets
 * @param depth Current recursion depth
 * @param throwStack Active stack of enclosing try throw-snapshot collectors
 * @returns {ConnexionNodeEnclosingContext} Resulting context after traversing node
 */
function indexNodeContexts(
  node: any,
  context: ConnexionNodeEnclosingContext,
  map: WeakMap<object, ConnexionNodeEnclosingContext>,
  assignTargets: WeakSet<object>,
  depth: number,
  throwStack: ThrowSnapshotStack = []
): ConnexionNodeEnclosingContext {
  if (!node || typeof node !== 'object' || depth > MAX_CONTEXT_WALK_DEPTH) return context
  const recurse = (
    child: any,
    nextCtx: ConnexionNodeEnclosingContext,
    nextDepth: number
  ): ConnexionNodeEnclosingContext => indexNodeContexts(child, nextCtx, map, assignTargets, nextDepth, throwStack)
  if (Array.isArray(node)) return indexStatementList(node, context, depth, recurse, throwStack, indexNodeContexts)
  if (node.type) {
    map.set(node, context)
    recordAssignmentTarget(node, assignTargets)
  }
  if (node.type === 'CallExpression') {
    recurse(node.callee, context, depth + 1)
    for (const arg of Array.isArray(node.arguments) ? node.arguments : []) {
      recurse(arg?.type === 'VariableDeclaration' ? arg.init : arg, context, depth + 1)
    }
    return context
  }
  if (node.type === 'ScopedStatement' && Array.isArray(node.body)) {
    return indexStatementList(node.body, context, depth, recurse, throwStack, indexNodeContexts)
  }
  indexGenericChildren(node, computeNextContext(node, context), depth, recurse)
  return context
}

/**
 * Checks whether an object's prototype defines a setter for `ast`.
 * @param obj Candidate function closure object
 * @returns {boolean} True when a prototype setter exists for `ast`
 */
function hasAstSetter(obj: any): boolean {
  let proto = Object.getPrototypeOf(obj)
  while (proto && proto !== Object.prototype) {
    const desc = Object.getOwnPropertyDescriptor(proto, 'ast')
    if (desc) return Boolean(desc.set)
    proto = Object.getPrototypeOf(proto)
  }
  return false
}

/**
 * Expands a function closure with any redefined method nodes stored in its `overloaded` list.
 * @param fclos Base function closure
 * @returns {any[]} Base closure plus overload clones
 */
function expandFclosWithOverloads(fclos: any): any[] {
  const result = [fclos]
  const overloaded = fclos?.overloaded
  if (!overloaded || typeof overloaded[Symbol.iterator] !== 'function') return result
  const useSetter = hasAstSetter(fclos)
  for (const overloadNode of overloaded) {
    if (!overloadNode || overloadNode === fclos?.ast?.node) continue
    const cloned = lodashCloneWithTag(fclos)
    const clonedDef = { ...overloadNode }
    if (useSetter) {
      cloned.ast = clonedDef
      if (cloned.ast && typeof cloned.ast === 'object') cloned.ast.fdef = clonedDef
    } else {
      cloned.ast = { ...fclos.ast, node: clonedDef, fdef: clonedDef }
    }
    cloned.overloaded = undefined
    result.push(cloned)
  }
  return result
}

/**
 * Builds an index of function closures keyed by normalized relative POSIX path and function name.
 * @param moduleManager Analyzer module manager
 * @param baseDir Project root directory
 * @returns {Map<string, any[]>} Lookup map of filePath::funcName to candidate closures
 */
function buildNormalizedFclosIndex(moduleManager: any, baseDir: string): Map<string, any[]> {
  const allFclos = AstUtil.satisfy(
    moduleManager,
    (n: any) => n.vtype === 'fclos',
    (_node: any, prop: any) => prop === '_field',
    null,
    true
  )
  const index = new Map<string, any[]>()
  if (!Array.isArray(allFclos)) return index
  for (const baseFclos of allFclos) {
    for (const fclos of expandFclosWithOverloads(baseFclos)) {
      const sourcefile = fclos?.ast?.node?.loc?.sourcefile
      const funcName = fclos?.ast?.node?.id?.name
      if (typeof sourcefile !== 'string' || typeof funcName !== 'string') continue
      const key = `${toRelativePosixPath(sourcefile, baseDir)}::${funcName}`
      const existing = index.get(key)
      if (existing) existing.push(fclos)
      else index.set(key, [fclos])
    }
  }
  return index
}

/**
 * Standalone Python Connexion web framework taint analysis checker.
 */
class ConnexionTaintChecker extends PythonTaintAbstractChecker {
  private nodeContextMap: WeakMap<object, ConnexionNodeEnclosingContext> = new WeakMap()

  private assignTargets: WeakSet<object> = new WeakSet()

  private connexionSourceRules: ConnexionSourceScopeEntry[] = []

  /**
   * Initializes ConnexionTaintChecker with the standalone Connexion checker ID.
   * @param resultManager Result manager receiving findings
   */
  constructor(resultManager: any) {
    super(resultManager, CONNEXION_CHECKER_ID)
  }

  /**
   * Collects Connexion OpenAPI entrypoints, indexes AST enclosing scopes, and prepares scoped sources.
   * Clears previously registered Connexion rules so repeated calls on one checker instance stay idempotent.
   * @param analyzer PythonAnalyzer instance
   * @returns {void}
   */
  triggerAtStartOfAnalyze(analyzer: any): void {
    this.nodeContextMap = new WeakMap()
    this.assignTargets = new WeakSet()
    this.connexionSourceRules = []
    if (Array.isArray(this.sourceScope?.value)) {
      this.sourceScope.value = this.sourceScope.value.filter(
        (entry: ConnexionSourceScopeEntry) => !entry?.attribute || !CONNEXION_SCOPED_ATTRS.has(entry.attribute)
      )
    }

    const fileManager = analyzer?.topScope?.context?.files || {}
    const moduleManager = analyzer?.topScope?.context?.modules
    const sourceLinesCache = new Map<string, string[] | null>()
    const filenameAstObj: Record<string, any> = {}
    for (const filename of Object.keys(fileManager)) {
      const astNode = fileManager[filename]?.astNode
      if (astNode && typeof astNode === 'object') {
        filenameAstObj[filename] = astNode
        indexNodeContexts(
          astNode,
          {
            insideNestedClass: false,
            shadowedReceivers: new Set(),
            seededProxyRoots: extractModuleRequestRoots(astNode),
            sourceLinesCache,
          },
          this.nodeContextMap,
          this.assignTargets,
          0
        )
      }
    }

    if (Config.entryPointMode !== 'ONLY_CUSTOM') {
      const { connexionEntryPointArray, connexionEntryPointSourceArray } = findConnexionEntryPointAndSource(
        filenameAstObj,
        Config.maindir
      )
      this.connexionSourceRules = connexionEntryPointSourceArray
      if (Array.isArray(this.sourceScope?.value)) {
        this.sourceScope.value.push(...connexionEntryPointSourceArray)
      }
      this.registerCollectedEntryPoints(analyzer, moduleManager, connexionEntryPointArray)
    }

    this.addSourceTagForSourceScope(CONNEXION_TAINT_TAG, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(CONNEXION_TAINT_TAG, this.checkerRuleConfigContent)
  }

  /**
   * Builds a stable deduplication key for a function closure using normalized file path, name, and 4 coordinates.
   * @param valFunc Function closure symbol value
   * @returns {string | null} Stable identity key or null when metadata is incomplete
   */
  private buildStableEntryPointKey(valFunc: any): string | null {
    const node = valFunc?.ast?.node ?? valFunc?.ast?.fdef
    const sourcefile = node?.loc?.sourcefile
    const funcName = node?.id?.name
    const start = node?.loc?.start
    const end = node?.loc?.end
    if (
      typeof sourcefile !== 'string' ||
      typeof funcName !== 'string' ||
      !isValidCoordSpan(start?.line, start?.column, end?.line, end?.column)
    ) {
      return null
    }
    return `${normalizeSourcePath(sourcefile)}::${funcName}::${start.line}:${start.column}-${end.line}:${end.column}`
  }

  /**
   * Registers collected Connexion entrypoints on analyzer without duplicates.
   * @param analyzer PythonAnalyzer instance
   * @param moduleManager Analyzer module manager
   * @param rawEntryPoints Collected entrypoint metadata array
   * @returns {void}
   */
  private registerCollectedEntryPoints(analyzer: any, moduleManager: any, rawEntryPoints: any[]): void {
    if (!moduleManager || rawEntryPoints.length === 0) return
    const fclosIndex = buildNormalizedFclosIndex(moduleManager, Config.maindir)
    const seenKeys = new Set<string>()
    for (const existingEp of analyzer.entryPoints || []) {
      const key = this.buildStableEntryPointKey(existingEp?.entryPointSymVal)
      if (key) seenKeys.add(key)
    }
    for (const rawEp of rawEntryPoints) {
      const absPath = resolveRuleFilePath(rawEp.filePath, Config.maindir)
      const lookupKey = `${toRelativePosixPath(absPath, Config.maindir)}::${rawEp.functionName}`
      const candidates = (fclosIndex.get(lookupKey) || []).filter((c: any) => matchesEntryPointLoc(c, rawEp))
      for (const valFunc of candidates) {
        const key = this.buildStableEntryPointKey(valFunc)
        if (!key || seenKeys.has(key)) continue
        seenKeys.add(key)
        const ep = new EntryPoint(Constant.ENGIN_START_FUNCALL)
        ep.filePath = rawEp.filePath
        ep.functionName = rawEp.functionName
        ep.attribute = rawEp.attribute || 'HTTP'
        ep.funcReceiverType = rawEp.funcReceiverType
        ep.entryPointSymVal = valFunc
        ep.scopeVal = valFunc.parent
        analyzer.entryPoints.push(ep)
      }
    }
  }

  /**
   * Finds a matching Connexion scoped source rule honoring optional API mode predicates.
   * @param node AST node whose location is checked
   * @param sourcePath Parameter name or receiver path
   * @param expectedAttr Scoped source attribute tag
   * @param predicate Optional API-mode filter evaluated against matched rule
   * @returns {ConnexionSourceScopeEntry | null} Matched rule or null
   */
  private findMatchingRule(
    node: any,
    sourcePath: string,
    expectedAttr: string,
    predicate?: (rule: ConnexionSourceScopeEntry) => boolean
  ): ConnexionSourceScopeEntry | null {
    if (this.connexionSourceRules.length === 0) return null
    const context = this.nodeContextMap.get(node)
    for (const rule of this.connexionSourceRules) {
      if (predicate && !predicate(rule)) continue
      if (matchesScopedConnexionSource(node?.loc, sourcePath, rule, expectedAttr, Config.maindir, context)) {
        return rule
      }
    }
    return null
  }

  /**
   * Marks a symbolic value with taint when a scoped rule matched and the tag is absent.
   * @param target Symbolic value to taint
   * @param node AST node for taint path location
   * @param rule Matched source rule
   * @returns {void}
   */
  private applyMatchedTaint(target: any, node: any, rule: ConnexionSourceScopeEntry | null): void {
    if (rule && target && !target.taint?.containsTag(rule.kind)) {
      IntroduceTaint.markTaintSource(target, { path: node, kind: rule.kind })
    }
  }

  /**
   * Marks OpenAPI-declared Connexion handler parameters as tainted.
   * @param analyzer PythonAnalyzer instance
   * @param scope Current scope
   * @param node Identifier AST node
   * @param state Analysis state
   * @param info Hook info containing res
   * @returns {void}
   */
  triggerAtIdentifier(analyzer: any, scope: any, node: any, state: any, info: any): void {
    const res = info?.res
    if (!res || !node?.name) return
    const nonConnexionRules = this.sourceScope.value.filter(
      (entry: ConnexionSourceScopeEntry) => !entry?.attribute || !CONNEXION_SCOPED_ATTRS.has(entry.attribute)
    )
    if (nonConnexionRules.length > 0) {
      const result = IntroduceTaint.introduceTaintAtIdentifier(analyzer, scope, node, res, nonConnexionRules)
      if (result !== undefined) info.res = result
    }
    if (isPrimitiveLiteralValue(info.res) || this.assignTargets.has(node)) return
    this.applyMatchedTaint(info.res, node, this.findMatchingRule(node, node.name, CONNEXION_PARAM_SOURCE_ATTR))
  }

  /**
   * Marks version-appropriate `connexion.request` attribute and subscript reads as tainted.
   * @param analyzer PythonAnalyzer instance
   * @param scope Current scope
   * @param node MemberAccess AST node
   * @param state Analysis state
   * @param info Hook info containing res
   * @returns {void}
   */
  triggerAtMemberAccess(analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (!info?.res || node?.type !== 'MemberAccess' || isPrimitiveLiteralValue(info.res)) return
    const reqInfo = getConnexionRequestAttrInfo(node) ?? getConnexionRequestSubscriptInfo(node)
    if (!reqInfo) return
    const rule = this.findMatchingRule(node, reqInfo.receiver, CONNEXION_REQUEST_SOURCE_ATTR, (r) =>
      isRequestAttrAllowedInMode(reqInfo.attr, r.apiMode)
    )
    this.applyMatchedTaint(info.res, node, rule)
  }

  /**
   * Marks version-appropriate `connexion.request` method and dict getter calls as tainted.
   * @param analyzer PythonAnalyzer instance
   * @param scope Current scope
   * @param node CallExpression AST node
   * @param state Analysis state
   * @param info Hook info containing fclos, ret, callInfo
   * @returns {void}
   */
  triggerAtFunctionCallAfter(analyzer: any, scope: any, node: any, state: any, info: any): void {
    super.triggerAtFunctionCallAfter(analyzer, scope, node, state, info)
    const ret = info?.ret
    if (!ret || !node || isPrimitiveLiteralValue(ret)) return
    const callInfo = getConnexionRequestCallInfo(node)
    if (!callInfo) return
    const rule = this.findMatchingRule(node, callInfo.receiver, CONNEXION_REQUEST_SOURCE_ATTR, (r) => {
      if (callInfo.method) return isRequestMethodAllowedInMode(callInfo.method, r.apiMode)
      return callInfo.attr ? isRequestAttrAllowedInMode(callInfo.attr, r.apiMode) : false
    })
    this.applyMatchedTaint(ret, node, rule)
  }
}

module.exports = ConnexionTaintChecker
