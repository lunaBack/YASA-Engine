import * as Constant from '../../../../../util/constant'
import type {
  CollectedFunctionEntry,
  SourceLinesCache,
} from '../../common/entrypoint-collector/decorator-collector-util'
import {
  MAX_AST_DEPTH,
  collectDecoratorParamSources,
  extractNameSegments,
  getSourceLines,
  hasOwn,
  isNamedIdentifier,
  toRelativeFilePath,
  unwrapDecoratorCall,
} from '../../common/entrypoint-collector/decorator-collector-util'

// eslint-disable-next-line @typescript-eslint/no-var-requires
const EntryPoint = require('../../../common/entrypoint/entrypoint')
// eslint-disable-next-line @typescript-eslint/no-var-requires
const config = require('../../../../../config')

const MCP_TOOL_DECORATORS = new Set(['tool', 'call_tool'])
const MCP_SINGLE_RECEIVERS = new Set(['mcp', 'fastmcp', 'mcp_server', 'server'])
const MCP_PAIR_RECEIVERS = new Set(['app.mcp', 'self.mcp', 'app.server', 'self.server'])
const MCP_EXPORTABLE_INVALIDATED_NAMES = new Set(['mcp', 'fastmcp', 'mcp_server'])
const MCP_MODULE_PREFIXES = ['mcp', 'fastmcp']
const MCP_CONSTRUCTOR_SOURCES = new Set([
  'mcp',
  'mcp.server',
  'mcp.server.fastmcp',
  'mcp.server.lowlevel',
  'fastmcp',
  'fastmcp.server',
])
const MCP_CONSTRUCTOR_NAMES = new Set(['FastMCP', 'Server', 'MCPServer'])

interface McpBindingState {
  mcpModules: Set<string>
  mcpConstructors: Set<string>
  boundReceivers: Set<string>
  invalidatedReceivers: Set<string>
  bodyInvalidated: Set<string>
  everBoundMcpReceivers: Set<string>
  terminated: boolean
  terminatedByThrow: boolean
}

type SetStateKey = Exclude<keyof McpBindingState, 'terminated' | 'terminatedByThrow'>

interface ScopedFunctionCandidate extends CollectedFunctionEntry {
  bindings: McpBindingState
  funcKey: string
  scopePath: string
  className: string | null
  candidateId: string
  declaredParams: Set<string>
  parentId: string | null
}

interface FactoryArgSpec {
  name: string | null
  index: number
  isMcp: boolean
}

interface FactoryCallRecord {
  callerScopePath: string
  callerClassName: string | null
  calleeSegments: string[]
  args: FactoryArgSpec[]
}

interface UnreachableHandlerFunction {
  node: any
  state: McpBindingState
}

interface McpTraversalContext {
  out: ScopedFunctionCandidate[]
  callRecords: FactoryCallRecord[]
  unreachableHandlers: UnreachableHandlerFunction[]
  visited: Set<any>
  sourceLinesCache: SourceLinesCache
  nextId: number
  tryThrowSnapshots: McpBindingState[] | null
  tryEarlyExitSnapshots: McpBindingState[] | null
}

/**
 * Create a shallow clone of binding sets so inner scopes/branches do not leak outward.
 * @param state Parent binding state
 * @returns {McpBindingState} Cloned binding state
 */
function cloneBindingState(state: McpBindingState): McpBindingState {
  return {
    mcpModules: new Set(state.mcpModules),
    mcpConstructors: new Set(state.mcpConstructors),
    boundReceivers: new Set(state.boundReceivers),
    invalidatedReceivers: new Set(state.invalidatedReceivers),
    bodyInvalidated: new Set(state.bodyInvalidated),
    everBoundMcpReceivers: new Set(state.everBoundMcpReceivers),
    terminated: state.terminated,
    terminatedByThrow: state.terminatedByThrow,
  }
}

/**
 * Create an empty binding state for a file.
 * @returns {McpBindingState} Empty state
 */
function createEmptyBindingState(): McpBindingState {
  return {
    mcpModules: new Set<string>(),
    mcpConstructors: new Set<string>(),
    boundReceivers: new Set<string>(),
    invalidatedReceivers: new Set<string>(),
    bodyInvalidated: new Set<string>(),
    everBoundMcpReceivers: new Set<string>(),
    terminated: false,
    terminatedByThrow: false,
  }
}

/**
 * Union all elements from branches into a single set for a given key.
 * @param branches Branch states
 * @param key Set property name on McpBindingState
 * @returns {Set<string>} Unioned set
 */
function unionStateSet(branches: McpBindingState[], key: SetStateKey): Set<string> {
  const result = new Set<string>()
  for (const branch of branches) {
    for (const item of branch[key]) {
      result.add(item)
    }
  }
  return result
}

/**
 * Compute names invalidated across every branch and not active in any branch.
 * @param branches Sibling branch states
 * @param merged Partially merged state with active unions
 * @param key Invalidation set key
 * @returns {Set<string>} Unconditionally invalidated names
 */
function intersectInvalidated(
  branches: McpBindingState[],
  merged: McpBindingState,
  key: 'invalidatedReceivers' | 'bodyInvalidated'
): Set<string> {
  const result = new Set<string>()
  const allNames = unionStateSet(branches, key)
  for (const name of allNames) {
    const isActive =
      merged.boundReceivers.has(name) || merged.mcpConstructors.has(name) || merged.mcpModules.has(name)
    if (!isActive && branches.every((b) => b[key].has(name))) {
      result.add(name)
    }
  }
  return result
}

/**
 * Merge multiple branch binding states using order-independent may-reachability.
 * A receiver stays valid if at least one branch binds or leaves it un-invalidated;
 * it is invalidated only when every branch invalidates it and no branch binds it.
 * @param branchStates Resulting states of sibling branches
 * @returns {McpBindingState} Order-independent merged state
 */
function mergeBindingStates(branchStates: McpBindingState[]): McpBindingState {
  const merged = createEmptyBindingState()
  if (branchStates.length === 0) {
    return merged
  }
  merged.mcpModules = unionStateSet(branchStates, 'mcpModules')
  merged.mcpConstructors = unionStateSet(branchStates, 'mcpConstructors')
  merged.boundReceivers = unionStateSet(branchStates, 'boundReceivers')
  merged.everBoundMcpReceivers = unionStateSet(branchStates, 'everBoundMcpReceivers')
  merged.invalidatedReceivers = intersectInvalidated(branchStates, merged, 'invalidatedReceivers')
  merged.bodyInvalidated = intersectInvalidated(branchStates, merged, 'bodyInvalidated')
  merged.terminated = branchStates.every((b) => b.terminated)
  merged.terminatedByThrow = branchStates.every((b) => b.terminatedByThrow)
  return merged
}

/**
 * Check whether an import module name belongs to MCP or FastMCP.
 * @param moduleName Imported module string
 * @returns {boolean} True when module belongs to MCP/FastMCP
 */
function isMcpModuleName(moduleName: string): boolean {
  return MCP_MODULE_PREFIXES.some((prefix) => moduleName === prefix || moduleName.startsWith(`${prefix}.`))
}

/**
 * Check whether a receiver segment list refers to an active MCP server receiver.
 * Respects explicit bindings, reassignment invalidation, and well-known MCP receiver names.
 * @param segments Receiver identifier segments (excluding trailing .tool / .call_tool)
 * @param state Active binding state
 * @returns {boolean} True when the receiver is recognized as an MCP server
 */
function isKnownMcpReceiver(segments: string[], state: McpBindingState): boolean {
  if (segments.length === 0) {
    return false
  }
  const fullReceiver = segments.join('.')
  if (state.invalidatedReceivers.has(fullReceiver)) {
    return false
  }
  if (segments.length === 1 && state.invalidatedReceivers.has(segments[0])) {
    return false
  }
  if (state.boundReceivers.has(fullReceiver)) {
    return true
  }
  if (segments.length === 1) {
    return MCP_SINGLE_RECEIVERS.has(segments[0])
  }
  const pair = segments.slice(-2).join('.')
  if (state.invalidatedReceivers.has(pair)) {
    return false
  }
  return MCP_PAIR_RECEIVERS.has(pair)
}

/**
 * Delete exact and dot-prefixed entries matching targetName from a binding set.
 * @param set Active binding set
 * @param targetName Root name being replaced
 * @param state Binding state collecting ever-bound and invalidated entries
 * @param fromBody True when invalidated by an executable body statement
 */
function deletePrefixedEntries(
  set: Set<string>,
  targetName: string,
  state: McpBindingState,
  fromBody: boolean
): void {
  const prefix = `${targetName}.`
  for (const entry of Array.from(set)) {
    if (entry === targetName || entry.startsWith(prefix)) {
      set.delete(entry)
      state.everBoundMcpReceivers.add(entry)
      state.invalidatedReceivers.add(entry)
      if (fromBody) {
        state.bodyInvalidated.add(entry)
      }
    }
  }
}

/**
 * Remove a name and all its dot-prefixed children from active MCP binding sets.
 * @param targetName Dotted variable, alias, or receiver root name
 * @param state Active binding state
 * @param fromBody True when invalidated by an executable body statement (not param shadow)
 */
function invalidateBinding(targetName: string, state: McpBindingState, fromBody: boolean): void {
  deletePrefixedEntries(state.boundReceivers, targetName, state, fromBody)
  deletePrefixedEntries(state.mcpConstructors, targetName, state, fromBody)
  deletePrefixedEntries(state.mcpModules, targetName, state, fromBody)
  state.invalidatedReceivers.add(targetName)
  if (fromBody) {
    state.bodyInvalidated.add(targetName)
  }
}

/**
 * Clear invalidation flags when a name is freshly assigned an MCP binding.
 * @param targetName Dotted name
 * @param state Active binding state
 */
function markBindingActive(targetName: string, state: McpBindingState): void {
  state.everBoundMcpReceivers.add(targetName)
  state.invalidatedReceivers.delete(targetName)
  state.bodyInvalidated.delete(targetName)
}

/**
 * Check whether an initializer expression constructs or aliases an MCP receiver.
 * Refuses textual module-prefix fallback when the root identifier has been invalidated.
 * @param initNode Right-hand side AST expression
 * @param state Active binding state
 * @param sourceLinesCache Source line cache for subscript detection
 * @returns {boolean} True when expression produces an MCP receiver
 */
function isMcpValueExpression(initNode: any, state: McpBindingState, sourceLinesCache: SourceLinesCache): boolean {
  if (!initNode || typeof initNode !== 'object') {
    return false
  }
  if (initNode.type === 'CallExpression') {
    const calleeSegs = extractNameSegments(initNode.callee, sourceLinesCache)
    if (!calleeSegs || calleeSegs.length === 0) {
      return false
    }
    const dotted = calleeSegs.join('.')
    if (state.invalidatedReceivers.has(calleeSegs[0]) || state.invalidatedReceivers.has(dotted)) {
      return false
    }
    if (calleeSegs.length === 1 && state.mcpConstructors.has(calleeSegs[0])) {
      return true
    }
    const leaf = calleeSegs[calleeSegs.length - 1]
    const receiver = calleeSegs.slice(0, -1).join('.')
    return MCP_CONSTRUCTOR_NAMES.has(leaf) && (state.mcpModules.has(receiver) || isMcpModuleName(dotted))
  }
  const refSegs = extractNameSegments(initNode, sourceLinesCache)
  return refSegs ? isKnownMcpReceiver(refSegs, state) : false
}

const THROWING_EXPR_TYPES = new Set([
  'ImportExpression',
  'CallExpression',
  'MemberAccess',
  'NewExpression',
  'SpreadElement',
])
const NON_EXPR_AST_KEYS = new Set(['parent', 'loc', '_meta', 'type', 'operator', 'name', 'value', 'literalType'])

/**
 * Determine whether an AST expression (or any nested sub-expression) may raise at runtime.
 * Recognizes ImportExpression, CallExpression, MemberAccess, NewExpression, and SpreadElement.
 * Deterministic literals and plain identifier reads return false.
 * @param expr AST expression node
 * @param depth Current recursion depth
 * @param visited Cycle guard
 * @returns {boolean} True if evaluating expr can throw
 */
function expressionMayThrow(expr: any, depth = 0, visited = new Set<any>()): boolean {
  if (!expr || typeof expr !== 'object' || depth > MAX_AST_DEPTH || visited.has(expr)) {
    return false
  }
  visited.add(expr)
  if (Array.isArray(expr)) {
    return expr.some((item) => expressionMayThrow(item, depth + 1, visited))
  }
  if (typeof expr.type === 'string' && THROWING_EXPR_TYPES.has(expr.type)) {
    return true
  }
  for (const key of Object.keys(expr)) {
    if (NON_EXPR_AST_KEYS.has(key)) {
      continue
    }
    if (expressionMayThrow(expr[key], depth + 1, visited)) {
      return true
    }
  }
  return false
}

/**
 * Determine whether a statement inside a try block may raise an exception.
 * @param node Statement AST node
 * @returns {boolean} True if executing node can transfer control to an except handler
 */
function statementMayThrow(node: any): boolean {
  if (!node || typeof node !== 'object') {
    return false
  }
  if (node.type === 'ThrowStatement') {
    return true
  }
  if (node.type === 'ExpressionStatement' || node.type === 'ReturnStatement') {
    const expr = node.type === 'ExpressionStatement' ? node.expression : node.argument
    return expressionMayThrow(expr)
  }
  if (node.type === 'VariableDeclaration') {
    return expressionMayThrow(node.init)
  }
  if (node.type === 'AssignmentExpression') {
    return node.left?.type === 'MemberAccess' || expressionMayThrow(node.right)
  }
  return false
}

/**
 * Push a cloned snapshot of the current binding state onto tryThrowSnapshots if active.
 * @param state Current binding state
 * @param ctx Traversal context
 */
function pushTryThrowSnapshot(state: McpBindingState, ctx: McpTraversalContext): void {
  if (ctx.tryThrowSnapshots) {
    ctx.tryThrowSnapshots.push(cloneBindingState(state))
  }
}

/**
 * Snapshot the current binding state before a potentially throwing try-body statement.
 * @param node Statement AST node
 * @param state Current binding state
 * @param ctx Traversal context
 */
function recordTryThrowSnapshot(node: any, state: McpBindingState, ctx: McpTraversalContext): void {
  if (ctx.tryThrowSnapshots && statementMayThrow(node)) {
    pushTryThrowSnapshot(state, ctx)
  }
}

/**
 * Record an ImportExpression variable declaration into MCP binding state.
 * Unrelated imports overwrite and invalidate any prior MCP alias/constructor/receiver.
 * @param node VariableDeclaration AST node with ImportExpression init
 * @param state Active binding state
 */
function recordImportBinding(node: any, state: McpBindingState): void {
  const localName = node.id?.name
  const importExpr = node.init
  if (typeof localName !== 'string' || !importExpr || importExpr.type !== 'ImportExpression') {
    return
  }
  const fromValue = importExpr.from?.type === 'Literal' ? String(importExpr.from.value || '') : ''
  const importedName =
    importExpr.imported?.type === 'Literal'
      ? String(importExpr.imported.value || '')
      : String(importExpr.imported?.name || '')

  invalidateBinding(localName, state, true)
  if (!fromValue && isMcpModuleName(importedName)) {
    state.mcpModules.add(localName)
    markBindingActive(localName, state)
    return
  }
  if (fromValue && isMcpModuleName(fromValue)) {
    if (MCP_CONSTRUCTOR_SOURCES.has(fromValue) && MCP_CONSTRUCTOR_NAMES.has(importedName)) {
      state.mcpConstructors.add(localName)
    } else {
      state.mcpModules.add(localName)
    }
    markBindingActive(localName, state)
  }
}

/**
 * Record a call expression (Identifier or MemberAccess callee, positional and keyword args).
 * @param callNode CallExpression AST node
 * @param scopePath Current lexical scope path
 * @param callerClassName Enclosing class name or null
 * @param state Active binding state
 * @param callRecords Output call records
 * @param sourceLinesCache Source line cache
 */
function recordFactoryCall(
  callNode: any,
  scopePath: string,
  callerClassName: string | null,
  state: McpBindingState,
  callRecords: FactoryCallRecord[],
  sourceLinesCache: SourceLinesCache
): void {
  if (!callNode || callNode.type !== 'CallExpression' || !Array.isArray(callNode.arguments)) {
    return
  }
  const calleeSegments = extractNameSegments(callNode.callee, sourceLinesCache)
  if (!calleeSegments || calleeSegments.length === 0) {
    return
  }
  const args: FactoryArgSpec[] = callNode.arguments.map((arg: any, index: number) => {
    const isKwArg = arg?.type === 'VariableDeclaration' && isNamedIdentifier(arg.id)
    const valueExpr = isKwArg ? arg.init : arg
    return {
      name: isKwArg ? arg.id.name : null,
      index,
      isMcp: isMcpValueExpression(valueExpr, state, sourceLinesCache),
    }
  })
  callRecords.push({ callerScopePath: scopePath, callerClassName, calleeSegments, args })
}

/**
 * Update receiver bindings for an assignment or variable declaration.
 * Also tracks factory calls appearing in assignment initializers.
 * @param targetNode LHS AST node
 * @param valueNode RHS AST node
 * @param scopePath Current lexical scope path
 * @param callerClassName Enclosing class name or null
 * @param state Active binding state
 * @param ctx Traversal context
 */
function recordReceiverBinding(
  targetNode: any,
  valueNode: any,
  scopePath: string,
  callerClassName: string | null,
  state: McpBindingState,
  ctx: McpTraversalContext
): void {
  recordFactoryCall(valueNode, scopePath, callerClassName, state, ctx.callRecords, ctx.sourceLinesCache)
  const targetSegs = extractNameSegments(targetNode, ctx.sourceLinesCache)
  if (!targetSegs || targetSegs.length === 0) {
    return
  }
  const targetName = targetSegs.join('.')
  if (isMcpValueExpression(valueNode, state, ctx.sourceLinesCache)) {
    state.boundReceivers.add(targetName)
    markBindingActive(targetName, state)
    return
  }
  if (valueNode !== undefined && valueNode !== null) {
    invalidateBinding(targetName, state, true)
  }
}

/**
 * Handle a uast4py Sequence node (e.g. chained assignment `a = b = FastMCP("x")`).
 * @param expressions Sequence child expressions
 * @param scopePath Current lexical scope path
 * @param callerClassName Enclosing class name or null
 * @param state Active binding state
 * @param ctx Traversal context
 * @param depth Current recursion depth
 * @param handleLeaf Recursive handleLeafStatement callback
 */
function handleSequenceStatement(
  expressions: any[],
  scopePath: string,
  callerClassName: string | null,
  state: McpBindingState,
  ctx: McpTraversalContext,
  depth: number,
  handleLeaf: typeof handleLeafStatement
): void {
  if (depth > MAX_AST_DEPTH) {
    return
  }
  for (const expr of expressions) {
    if (!expr || typeof expr !== 'object' || ctx.visited.has(expr)) {
      continue
    }
    ctx.visited.add(expr)
    handleLeaf(expr, scopePath, callerClassName, state, ctx, depth + 1)
  }
}

/**
 * Record an early ReturnStatement snapshot for an enclosing try/finally and mark state terminated.
 * @param state Active binding state
 * @param ctx Traversal context
 */
function recordReturnExit(state: McpBindingState, ctx: McpTraversalContext): void {
  if (ctx.tryEarlyExitSnapshots) {
    ctx.tryEarlyExitSnapshots.push(cloneBindingState(state))
  }
  state.terminated = true
}

/**
 * Handle leaf binding, throw, and call statements, recording try-throw snapshots before throwing nodes.
 * @param node Statement AST node
 * @param scopePath Current lexical scope path
 * @param callerClassName Enclosing class name or null
 * @param state Active binding state
 * @param ctx Traversal context
 * @param depth Current recursion depth
 * @returns {boolean} True when handled as a leaf statement
 */
function handleLeafStatement(
  node: any,
  scopePath: string,
  callerClassName: string | null,
  state: McpBindingState,
  ctx: McpTraversalContext,
  depth: number
): boolean {
  if (node.type === 'Sequence' && Array.isArray(node.expressions)) {
    handleSequenceStatement(node.expressions, scopePath, callerClassName, state, ctx, depth, handleLeafStatement)
    return true
  }
  recordTryThrowSnapshot(node, state, ctx)
  if (node.type === 'ThrowStatement') {
    state.terminated = true
    state.terminatedByThrow = true
    return true
  }
  if (node.type === 'VariableDeclaration') {
    if (node.init?.type === 'ImportExpression') {
      recordImportBinding(node, state)
    } else {
      recordReceiverBinding(node.id, node.init, scopePath, callerClassName, state, ctx)
    }
    return true
  }
  if (node.type === 'AssignmentExpression' && node.operator === '=') {
    recordReceiverBinding(node.left, node.right, scopePath, callerClassName, state, ctx)
    return true
  }
  if (node.type === 'ExpressionStatement' || node.type === 'ReturnStatement') {
    const callExpr = node.type === 'ExpressionStatement' ? node.expression : node.argument
    recordFactoryCall(callExpr, scopePath, callerClassName, state, ctx.callRecords, ctx.sourceLinesCache)
    if (node.type === 'ReturnStatement') {
      recordReturnExit(state, ctx)
    }
    return true
  }
  return false
}

/**
 * Extract declared parameter names for a FunctionDefinition AST node.
 * @param funcNode FunctionDefinition AST node
 * @returns {Set<string>} Non-empty parameter names
 */
function collectDeclaredParamNames(funcNode: any): Set<string> {
  const names = new Set<string>()
  const params = Array.isArray(funcNode?.parameters) ? funcNode.parameters : []
  for (const param of params) {
    const paramName = param?.id?.name
    if (typeof paramName === 'string' && paramName.trim()) {
      names.add(paramName)
    }
  }
  return names
}

/**
 * Build an inner function binding state where parameters shadow outer MCP bindings.
 * @param outerState Parent binding state
 * @param declaredParams Parameter names declared by the function
 * @returns {McpBindingState} Inner binding state
 */
function createFunctionInnerState(outerState: McpBindingState, declaredParams: Set<string>): McpBindingState {
  const innerState = cloneBindingState(outerState)
  for (const paramName of declaredParams) {
    if (
      innerState.boundReceivers.has(paramName) ||
      innerState.mcpConstructors.has(paramName) ||
      innerState.mcpModules.has(paramName)
    ) {
      invalidateBinding(paramName, innerState, false)
    }
    // Fresh parameters must not inherit an outer bodyInvalidated flag.
    innerState.bodyInvalidated.delete(paramName)
  }
  return innerState
}

/**
 * Collect FunctionDefinition nodes inside an unreachable except handler so default
 * FunctionTool matching does not re-register unreachable MCP decorators.
 * @param nodes Statement list or AST node inside skipped handler
 * @param state Binding state at the try statement entry
 * @param out Output list of unreachable handler functions
 * @param visited Cycle guard
 * @param depth Recursion depth
 */
function collectUnreachableHandlerFunctions(
  nodes: any,
  state: McpBindingState,
  out: UnreachableHandlerFunction[],
  visited: Set<any>,
  depth: number
): void {
  if (!nodes || typeof nodes !== 'object' || depth > MAX_AST_DEPTH || visited.has(nodes)) {
    return
  }
  visited.add(nodes)
  if (Array.isArray(nodes)) {
    for (const item of nodes) {
      collectUnreachableHandlerFunctions(item, state, out, visited, depth + 1)
    }
    return
  }
  if (nodes.type === 'FunctionDefinition') {
    out.push({ node: nodes, state: cloneBindingState(state) })
    collectUnreachableHandlerFunctions(nodes.body, state, out, visited, depth + 1)
    return
  }
  if (nodes.type === 'ClassDefinition' || nodes.type === 'BlockStatement' || nodes.type === 'ScopedStatement') {
    collectUnreachableHandlerFunctions(nodes.body, state, out, visited, depth + 1)
    return
  }
  if (nodes.type === 'IfStatement') {
    collectUnreachableHandlerFunctions(nodes.consequent, state, out, visited, depth + 1)
    collectUnreachableHandlerFunctions(nodes.alternative, state, out, visited, depth + 1)
    return
  }
  if (nodes.type === 'TryStatement') {
    collectUnreachableHandlerFunctions(nodes.body, state, out, visited, depth + 1)
    const handlers = Array.isArray(nodes.handlers) ? nodes.handlers : []
    for (const handler of handlers) {
      collectUnreachableHandlerFunctions(handler?.body, state, out, visited, depth + 1)
    }
    collectUnreachableHandlerFunctions(nodes.finalizer, state, out, visited, depth + 1)
  }
}

/**
 * Apply an assignment target/value pair to state without emitting candidates or call records.
 * @param targetNode LHS AST node
 * @param valueNode RHS AST node
 * @param state Binding state to advance
 * @param sourceLinesCache Source line cache
 */
function applyBindingAssignment(
  targetNode: any,
  valueNode: any,
  state: McpBindingState,
  sourceLinesCache: SourceLinesCache
): void {
  const targetSegs = extractNameSegments(targetNode, sourceLinesCache)
  if (!targetSegs || targetSegs.length === 0) {
    return
  }
  const targetName = targetSegs.join('.')
  if (isMcpValueExpression(valueNode, state, sourceLinesCache)) {
    state.boundReceivers.add(targetName)
    markBindingActive(targetName, state)
  } else if (valueNode !== undefined && valueNode !== null) {
    invalidateBinding(targetName, state, true)
  }
}

/**
 * Apply a single binding-mutating leaf node to state without emitting candidates or call records.
 * @param node Leaf AST node
 * @param state Binding state to advance
 * @param sourceLinesCache Source line cache
 */
function advanceLeafBinding(node: any, state: McpBindingState, sourceLinesCache: SourceLinesCache): void {
  if (node.type === 'VariableDeclaration') {
    if (node.init?.type === 'ImportExpression') {
      recordImportBinding(node, state)
    } else {
      applyBindingAssignment(node.id, node.init, state, sourceLinesCache)
    }
    return
  }
  if (node.type === 'AssignmentExpression' && node.operator === '=') {
    applyBindingAssignment(node.left, node.right, state, sourceLinesCache)
  }
}

/**
 * Advance a binding state through an IfStatement or TryStatement inside a finalizer.
 * @param node IfStatement or TryStatement AST node
 * @param state Binding state mutated in place
 * @param sourceLinesCache Source line cache
 * @param visited Cycle guard
 * @param depth Recursion depth
 * @param recurse Recursive finalizer walker
 */
/**
 * Merge only non-terminated branch states; mark result terminated if every branch terminated.
 * @param branches Sibling branch states (non-empty)
 * @returns {McpBindingState} Merged live state or terminated state
 */
function mergeLiveBranches(branches: McpBindingState[]): McpBindingState {
  const live = branches.filter((b) => !b.terminated)
  if (live.length > 0) {
    return mergeBindingStates(live)
  }
  const terminated = cloneBindingState(branches[0])
  terminated.terminated = true
  return terminated
}

/**
 * Advance a binding state through an IfStatement or TryStatement inside a finalizer.
 * @param node IfStatement or TryStatement AST node
 * @param state Binding state mutated in place
 * @param sourceLinesCache Source line cache
 * @param visited Cycle guard
 * @param depth Recursion depth
 * @param recurse Recursive finalizer walker
 */
function advanceBranchInFinalizer(
  node: any,
  state: McpBindingState,
  sourceLinesCache: SourceLinesCache,
  visited: Set<any>,
  depth: number,
  recurse: typeof advanceBindingsThroughFinalizer
): void {
  if (node.type === 'IfStatement') {
    const consState = cloneBindingState(state)
    const altState = cloneBindingState(state)
    recurse(node.consequent, consState, sourceLinesCache, visited, depth + 1)
    recurse(node.alternative, altState, sourceLinesCache, visited, depth + 1)
    Object.assign(state, mergeLiveBranches([consState, altState]))
    return
  }
  const innerState = cloneBindingState(state)
  recurse(node.body, innerState, sourceLinesCache, visited, depth + 1)
  const handlers = Array.isArray(node.handlers) ? node.handlers : []
  const branches: McpBindingState[] = [innerState]
  for (const handler of handlers) {
    const handlerState = cloneBindingState(state)
    recurse(handler?.body, handlerState, sourceLinesCache, visited, depth + 1)
    branches.push(handlerState)
  }
  const merged = mergeLiveBranches(branches)
  recurse(node.finalizer, merged, sourceLinesCache, visited, depth + 1)
  Object.assign(state, merged)
}

const TERMINATING_NODE_TYPES = new Set(['ReturnStatement', 'ThrowStatement'])

/**
 * Advance a binding state through a single non-array finalizer AST node.
 * @param node Non-array AST node
 * @param state Binding state mutated in place
 * @param sourceLinesCache Source line cache
 * @param visited Cycle guard
 * @param depth Recursion depth
 * @param recurse Recursive finalizer walker
 */
function advanceNodeInFinalizer(
  node: any,
  state: McpBindingState,
  sourceLinesCache: SourceLinesCache,
  visited: Set<any>,
  depth: number,
  recurse: typeof advanceBindingsThroughFinalizer
): void {
  const nodeType = node.type
  if (TERMINATING_NODE_TYPES.has(nodeType)) {
    state.terminated = true
  } else if (nodeType === 'Sequence' && Array.isArray(node.expressions)) {
    recurse(node.expressions, state, sourceLinesCache, visited, depth + 1)
  } else if (nodeType === 'VariableDeclaration' || nodeType === 'AssignmentExpression') {
    advanceLeafBinding(node, state, sourceLinesCache)
  } else if (nodeType === 'FunctionDefinition' || nodeType === 'ClassDefinition') {
    if (node.id?.name) {
      invalidateBinding(String(node.id.name), state, true)
    }
  } else if (nodeType === 'BlockStatement' || nodeType === 'ScopedStatement') {
    recurse(node.body, state, sourceLinesCache, visited, depth + 1)
  } else if (nodeType === 'IfStatement' || nodeType === 'TryStatement') {
    advanceBranchInFinalizer(node, state, sourceLinesCache, visited, depth, recurse)
  }
}

/**
 * Advance a binding state through a finalizer AST without re-collecting candidates or calls.
 * @param nodes Finalizer AST node or statement array
 * @param state Binding state mutated in place
 * @param sourceLinesCache Source line cache
 * @param visited Cycle guard
 * @param depth Recursion depth
 */
function advanceBindingsThroughFinalizer(
  nodes: any,
  state: McpBindingState,
  sourceLinesCache: SourceLinesCache,
  visited: Set<any>,
  depth: number
): void {
  if (!nodes || typeof nodes !== 'object' || depth > MAX_AST_DEPTH || visited.has(nodes)) {
    return
  }
  visited.add(nodes)
  if (Array.isArray(nodes)) {
    for (const item of nodes) {
      if (state.terminated) {
        break
      }
      advanceBindingsThroughFinalizer(item, state, sourceLinesCache, visited, depth + 1)
    }
    return
  }
  advanceNodeInFinalizer(nodes, state, sourceLinesCache, visited, depth, advanceBindingsThroughFinalizer)
}

/**
 * Advance a list of binding snapshots through a finalizer AST if present.
 * @param finalizer Finalizer AST node
 * @param snapshots Snapshots to advance in place
 * @param sourceLinesCache Source line cache
 */
function advanceSnapshotsThroughFinalizer(
  finalizer: any,
  snapshots: McpBindingState[],
  sourceLinesCache: SourceLinesCache
): void {
  if (!finalizer) {
    return
  }
  for (const snap of snapshots) {
    advanceBindingsThroughFinalizer(finalizer, snap, sourceLinesCache, new Set(), 0)
  }
}

const CATCH_ALL_EXCEPTION_NAMES = new Set(['Exception', 'BaseException'])

/**
 * Extract a UTF-8 byte-column-aware single-line source slice for an AST location.
 * @param loc AST loc object
 * @param sourceLinesCache Per-scan source line cache
 * @returns {string} Extracted slice or empty string
 */
function extractSingleLineSlice(loc: any, sourceLinesCache: SourceLinesCache): string {
  const lines = getSourceLines(loc?.sourcefile, sourceLinesCache)
  const rawLine = lines && loc?.start?.line ? lines[loc.start.line - 1] : null
  if (!rawLine || !loc?.end?.column) {
    return ''
  }
  const startByte = Math.max(0, (loc.start.column || 1) - 1)
  const endByte = Math.max(startByte, (loc.end.column || 1) - 1)
  return Buffer.from(rawLine, 'utf8').subarray(startByte, endByte).toString('utf8')
}

/**
 * Check whether a CatchClause acts as a catch-all handler (bare except, Exception, or BaseException).
 * @param handler CatchClause AST node
 * @param sourceLinesCache Source line cache for uast4py headers without `as` binding
 * @returns {boolean} True when handler consumes all ordinary exceptions
 */
function isCatchAllHandler(handler: any, sourceLinesCache: SourceLinesCache): boolean {
  const params = Array.isArray(handler?.parameter) ? handler.parameter : []
  if (params.length === 0 || params.every((p: any) => p === null || p === undefined)) {
    return true
  }
  for (const param of params) {
    if (param?.init?.type === 'Identifier' && CATCH_ALL_EXCEPTION_NAMES.has(param.init.name)) {
      return true
    }
    const headerText = extractSingleLineSlice(param?.loc, sourceLinesCache)
    if (/\b(Exception|BaseException)\b/.test(headerText)) {
      return true
    }
  }
  return false
}

/**
 * Check whether a try statement's finalizer AST contains at least one statement.
 * Real uast4py emits an empty ScopedStatement when a try/except has no finally clause.
 * @param finalizer Finalizer AST node
 * @returns {boolean} True when finalizer has executable statements
 */
function hasNonEmptyFinalizer(finalizer: any): boolean {
  if (!finalizer || typeof finalizer !== 'object') {
    return false
  }
  if (Array.isArray(finalizer)) {
    return finalizer.length > 0
  }
  if (finalizer.type === 'ScopedStatement' || finalizer.type === 'BlockStatement') {
    return Array.isArray(finalizer.body) ? finalizer.body.length > 0 : Boolean(finalizer.body)
  }
  return true
}

/**
 * Advance inner early-return snapshots through this try's finalizer and forward survivors upward.
 * Keeps early-return snapshots separate from ordinary continuation (normalCont).
 * @param finalizer Finalizer AST node
 * @param earlyExitSnapshots Early-return snapshots collected in this try's body/handlers
 * @param outerEarlyExits Enclosing try's early-exit snapshot list or null
 * @param sourceLinesCache Source line cache
 */
function forwardEarlyExitSnapshots(
  finalizer: any,
  earlyExitSnapshots: McpBindingState[],
  outerEarlyExits: McpBindingState[] | null,
  sourceLinesCache: SourceLinesCache
): void {
  if (earlyExitSnapshots.length === 0) {
    return
  }
  if (hasNonEmptyFinalizer(finalizer)) {
    advanceSnapshotsThroughFinalizer(finalizer, earlyExitSnapshots, sourceLinesCache)
    if (outerEarlyExits) {
      const surviving = earlyExitSnapshots.filter((s) => !s.terminated)
      if (surviving.length > 0) {
        outerEarlyExits.push(...surviving)
      }
    }
    return
  }
  if (outerEarlyExits) {
    outerEarlyExits.push(...earlyExitSnapshots)
  }
}

/**
 * Collect finalizer-thrown exceptions and forward all cleaned uncaught snapshots upward.
 * Suppresses body localSnapshots when any handler on this try is a catch-all handler.
 * @param outerSnapshots Parent try snapshot collector or null
 * @param localSnapshots Body uncaught exception snapshots
 * @param handlerSnapshots Handler uncaught exception snapshots
 * @param finalizerSnapshots Finalizer exception snapshots
 * @param hasCatchAll True when any except handler is catch-all
 */
function forwardUncaughtSnapshots(
  outerSnapshots: McpBindingState[] | null,
  localSnapshots: McpBindingState[],
  handlerSnapshots: McpBindingState[],
  finalizerSnapshots: McpBindingState[],
  hasCatchAll: boolean
): void {
  if (!outerSnapshots) {
    return
  }
  if (!hasCatchAll && localSnapshots.length > 0) {
    outerSnapshots.push(...localSnapshots)
  }
  if (handlerSnapshots.length > 0) {
    outerSnapshots.push(...handlerSnapshots)
  }
  if (finalizerSnapshots.length > 0) {
    outerSnapshots.push(...finalizerSnapshots)
  }
}

/**
 * Traverse TryStatement body, handlers, and finalizer while separating normal vs uncaught states.
 * @param node TryStatement AST node
 * @param state Active binding state (updated with normal continuation state)
 * @param ctx Traversal context
 * @param depth Current recursion depth
 * @param inClass Class-membership flag
 * @param scopePath Current lexical scope path
 * @param className Enclosing class name or null
 * @param parentId Enclosing FunctionDefinition candidate id or null
 * @param recurse Recursive collectMcpCandidates callback
 */
function runTryStatement(
  node: any,
  state: McpBindingState,
  ctx: McpTraversalContext,
  depth: number,
  inClass: boolean,
  scopePath: string,
  className: string | null,
  parentId: string | null,
  recurse: typeof collectMcpCandidates
): void {
  // Real uast4py visit_Try() emits body, handlers, and finalizer (not orelse).
  const bodyState = cloneBindingState(state)
  const localSnapshots: McpBindingState[] = []
  const handlerSnapshots: McpBindingState[] = []
  const finalizerSnapshots: McpBindingState[] = []
  const earlyExitSnapshots: McpBindingState[] = []
  const outerSnapshots = ctx.tryThrowSnapshots
  const outerEarlyExits = ctx.tryEarlyExitSnapshots

  ctx.tryThrowSnapshots = localSnapshots
  ctx.tryEarlyExitSnapshots = earlyExitSnapshots
  recurse(node.body, bodyState, ctx, depth + 1, inClass, scopePath, className, parentId)

  const normalBranchStates: McpBindingState[] = [bodyState]
  const handlers = Array.isArray(node.handlers) ? node.handlers : []
  const hasCatchAll = handlers.some((h: any) => isCatchAllHandler(h, ctx.sourceLinesCache))
  if (localSnapshots.length > 0) {
    const handlerEntryState = mergeBindingStates(localSnapshots)
    ctx.tryThrowSnapshots = handlerSnapshots
    for (const handler of handlers) {
      const handlerState = cloneBindingState(handlerEntryState)
      recurse(handler?.body, handlerState, ctx, depth + 1, inClass, scopePath, className, parentId)
      normalBranchStates.push(handlerState)
    }
  } else {
    for (const handler of handlers) {
      collectUnreachableHandlerFunctions(handler?.body, state, ctx.unreachableHandlers, new Set(), 0)
    }
  }
  const normalCont = mergeLiveBranches(normalBranchStates)

  const finBranches = normalBranchStates.filter((b) => !b.terminated)
  const finIncoming = hasCatchAll
    ? [...finBranches, ...earlyExitSnapshots, ...handlerSnapshots]
    : [...finBranches, ...earlyExitSnapshots, ...localSnapshots, ...handlerSnapshots]
  const finalizerEntryState = finIncoming.length > 0 ? mergeBindingStates(finIncoming) : createEmptyBindingState()
  finalizerEntryState.terminated = false
  finalizerEntryState.terminatedByThrow = false
  ctx.tryThrowSnapshots = finalizerSnapshots
  ctx.tryEarlyExitSnapshots = outerEarlyExits
  recurse(node.finalizer, finalizerEntryState, ctx, depth + 1, inClass, scopePath, className, parentId)
  ctx.tryThrowSnapshots = outerSnapshots

  advanceSnapshotsThroughFinalizer(
    node.finalizer,
    [normalCont, ...localSnapshots, ...handlerSnapshots],
    ctx.sourceLinesCache
  )
  forwardEarlyExitSnapshots(node.finalizer, earlyExitSnapshots, outerEarlyExits, ctx.sourceLinesCache)
  const finalizerTerminated = finalizerEntryState.terminated
  if (finalizerTerminated) {
    normalCont.terminated = true
  }
  forwardUncaughtSnapshots(
    outerSnapshots,
    finalizerTerminated ? [] : localSnapshots,
    finalizerTerminated ? [] : handlerSnapshots,
    finalizerSnapshots,
    hasCatchAll
  )
  Object.assign(state, normalCont)
}

/**
 * Handle branch-cloned IfStatement and TryStatement traversal with separated normal vs uncaught states.
 * @param node IfStatement or TryStatement AST node
 * @param state Active binding state (updated with merged normal continuation state)
 * @param ctx Traversal context
 * @param depth Current recursion depth
 * @param inClass Class-membership flag
 * @param scopePath Current lexical scope path
 * @param className Enclosing class name or null
 * @param parentId Enclosing FunctionDefinition candidate id or null
 * @param recurse Recursive collectMcpCandidates callback
 */
function handleBranchStatement(
  node: any,
  state: McpBindingState,
  ctx: McpTraversalContext,
  depth: number,
  inClass: boolean,
  scopePath: string,
  className: string | null,
  parentId: string | null,
  recurse: typeof collectMcpCandidates
): void {
  if (node.type === 'IfStatement') {
    if (expressionMayThrow(node.test)) {
      pushTryThrowSnapshot(state, ctx)
    }
    const consState = cloneBindingState(state)
    const altState = cloneBindingState(state)
    recurse(node.consequent, consState, ctx, depth + 1, inClass, scopePath, className, parentId)
    recurse(node.alternative, altState, ctx, depth + 1, inClass, scopePath, className, parentId)
    Object.assign(state, mergeLiveBranches([consState, altState]))
    return
  }
  runTryStatement(node, state, ctx, depth, inClass, scopePath, className, parentId, recurse)
}

/**
 * Record a FunctionDefinition candidate, traverse its body, and invalidate its name in outer scope.
 * @param node FunctionDefinition AST node
 * @param state Parent binding state
 * @param ctx Traversal context
 * @param depth Current recursion depth
 * @param inClass Class-membership flag
 * @param scopePath Current lexical scope path
 * @param className Enclosing class name or null
 * @param parentId Enclosing FunctionDefinition candidate id or null
 * @param recurse Recursive collectMcpCandidates callback
 */
function handleFunctionDefinitionNode(
  node: any,
  state: McpBindingState,
  ctx: McpTraversalContext,
  depth: number,
  inClass: boolean,
  scopePath: string,
  className: string | null,
  parentId: string | null,
  recurse: typeof collectMcpCandidates
): void {
  const funcName = typeof node.id?.name === 'string' ? node.id.name : ''
  const candidateId = `${scopePath}::${funcName}#${ctx.nextId++}`
  const declaredParams = collectDeclaredParamNames(node)
  const innerState = createFunctionInnerState(state, declaredParams)
  ctx.out.push({
    node,
    inClass,
    bindings: cloneBindingState(state),
    funcKey: funcName,
    scopePath,
    className,
    candidateId,
    declaredParams,
    parentId,
  })
  const prevSnapshots = ctx.tryThrowSnapshots
  const prevEarlyExits = ctx.tryEarlyExitSnapshots
  ctx.tryThrowSnapshots = null
  ctx.tryEarlyExitSnapshots = null
  recurse(node.body, innerState, ctx, depth + 1, false, candidateId, className, candidateId)
  ctx.tryThrowSnapshots = prevSnapshots
  ctx.tryEarlyExitSnapshots = prevEarlyExits
  if (funcName) {
    invalidateBinding(funcName, state, true)
  }
}

/**
 * Handle ClassDefinition traversal and invalidate its declared name in outer scope.
 * @param node ClassDefinition AST node
 * @param state Active binding state
 * @param ctx Traversal context
 * @param depth Current recursion depth
 * @param scopePath Current lexical scope path
 * @param parentId Enclosing FunctionDefinition candidate id or null
 * @param recurse Recursive collectMcpCandidates callback
 */
function handleClassDefinitionNode(
  node: any,
  state: McpBindingState,
  ctx: McpTraversalContext,
  depth: number,
  scopePath: string,
  parentId: string | null,
  recurse: typeof collectMcpCandidates
): void {
  const declaredClass = typeof node.id?.name === 'string' ? node.id.name : ''
  const classScope = `${scopePath}::class:${declaredClass}#${ctx.nextId++}`
  const prevSnapshots = ctx.tryThrowSnapshots
  const prevEarlyExits = ctx.tryEarlyExitSnapshots
  ctx.tryThrowSnapshots = null
  ctx.tryEarlyExitSnapshots = null
  recurse(node.body, cloneBindingState(state), ctx, depth + 1, true, classScope, declaredClass, parentId)
  ctx.tryThrowSnapshots = prevSnapshots
  ctx.tryEarlyExitSnapshots = prevEarlyExits
  if (declaredClass) {
    invalidateBinding(declaredClass, state, true)
  }
}

/**
 * Walk AST statements in order with branch-cloned, may-reachability binding merges.
 * Arrays and objects are registered in visited before descending to guard against cycles.
 * @param nodes Statement list or AST node
 * @param state Active binding state
 * @param ctx Traversal context
 * @param depth Current recursion depth
 * @param inClass True when directly inside a ClassDefinition body
 * @param scopePath Current lexical scope path
 * @param className Enclosing class name or null
 * @param parentId Enclosing FunctionDefinition candidate id or null
 */
function collectMcpCandidates(
  nodes: any,
  state: McpBindingState,
  ctx: McpTraversalContext,
  depth: number,
  inClass: boolean,
  scopePath: string,
  className: string | null,
  parentId: string | null
): void {
  if (!nodes || typeof nodes !== 'object' || depth > MAX_AST_DEPTH || ctx.visited.has(nodes)) {
    return
  }
  ctx.visited.add(nodes)

  if (Array.isArray(nodes)) {
    for (const item of nodes) {
      if (state.terminated) {
        collectUnreachableHandlerFunctions(item, state, ctx.unreachableHandlers, new Set(), 0)
        continue
      }
      collectMcpCandidates(item, state, ctx, depth + 1, inClass, scopePath, className, parentId)
    }
    return
  }
  if (handleLeafStatement(nodes, scopePath, className, state, ctx, depth)) {
    return
  }
  if (nodes.type === 'FunctionDefinition') {
    handleFunctionDefinitionNode(nodes, state, ctx, depth, inClass, scopePath, className, parentId, collectMcpCandidates)
    return
  }
  if (nodes.type === 'ClassDefinition') {
    handleClassDefinitionNode(nodes, state, ctx, depth, scopePath, parentId, collectMcpCandidates)
    return
  }
  if (nodes.type === 'BlockStatement' || nodes.type === 'ScopedStatement') {
    collectMcpCandidates(nodes.body, state, ctx, depth + 1, inClass, scopePath, className, parentId)
    return
  }
  if (nodes.type === 'IfStatement' || nodes.type === 'TryStatement') {
    handleBranchStatement(nodes, state, ctx, depth, inClass, scopePath, className, parentId, collectMcpCandidates)
  }
}

/**
 * Find the last candidate matching name inside an exact scope path.
 * @param candidates All candidates in the file
 * @param scopePath Exact scope path to search
 * @param calleeName Function name to match
 * @returns {ScopedFunctionCandidate | null} Matched candidate or null
 */
function findCandidateInScope(
  candidates: ScopedFunctionCandidate[],
  scopePath: string,
  calleeName: string
): ScopedFunctionCandidate | null {
  for (let i = candidates.length - 1; i >= 0; i--) {
    if (candidates[i].scopePath === scopePath && candidates[i].funcKey === calleeName) {
      return candidates[i]
    }
  }
  return null
}

/**
 * Find the last method candidate defined on a target class.
 * @param candidates All candidates in the file
 * @param targetClass Target class name
 * @param methodName Method name
 * @returns {ScopedFunctionCandidate | null} Matched candidate or null
 */
function findClassMethodCandidate(
  candidates: ScopedFunctionCandidate[],
  targetClass: string | null,
  methodName: string
): ScopedFunctionCandidate | null {
  if (!targetClass) {
    return null
  }
  for (let i = candidates.length - 1; i >= 0; i--) {
    if (candidates[i].className === targetClass && candidates[i].funcKey === methodName) {
      return candidates[i]
    }
  }
  return null
}

/**
 * Resolve the lexical target candidate for a factory call (Identifier or MemberAccess callee).
 * @param call Call record
 * @param candidates All candidates in the file
 * @returns {ScopedFunctionCandidate | null} Matched factory candidate or null
 */
function resolveScopedFactoryTarget(
  call: FactoryCallRecord,
  candidates: ScopedFunctionCandidate[]
): ScopedFunctionCandidate | null {
  const segs = call.calleeSegments
  if (segs.length >= 2) {
    const owner = segs[segs.length - 2]
    const targetClass = owner === 'cls' || owner === 'self' ? call.callerClassName : owner
    return findClassMethodCandidate(candidates, targetClass, segs[segs.length - 1])
  }
  const calleeName = segs[0]
  let scopeCursor = call.callerScopePath
  while (scopeCursor) {
    const matched = findCandidateInScope(candidates, scopeCursor, calleeName)
    if (matched) {
      return matched
    }
    const sepIdx = scopeCursor.lastIndexOf('::')
    if (sepIdx === -1) {
      break
    }
    scopeCursor = scopeCursor.slice(0, sepIdx)
  }
  return null
}

/**
 * Check whether nestedCandidate descends from factoryId without an intermediate parameter shadow.
 * @param nested Candidate to test
 * @param ancestorId Target factory candidateId
 * @param paramName Parameter name being forwarded
 * @param byId Candidate lookup map
 * @returns {boolean} True when nested is a non-shadowed descendant of ancestorId
 */
function isUnshadowedDescendant(
  nested: ScopedFunctionCandidate,
  ancestorId: string,
  paramName: string,
  byId: Map<string, ScopedFunctionCandidate>
): boolean {
  let cursor = nested.parentId
  const seen = new Set<string>()
  while (cursor && !seen.has(cursor)) {
    if (cursor === ancestorId) {
      return true
    }
    const mid = byId.get(cursor)
    if (!mid || mid.declaredParams.has(paramName)) {
      return false
    }
    seen.add(cursor)
    cursor = mid.parentId
  }
  return false
}

/**
 * Check whether a factory FunctionDefinition is decorated with @classmethod.
 * @param funcNode FunctionDefinition AST node
 * @returns {boolean} True when decorated with classmethod
 */
function isClassMethodFactory(funcNode: any): boolean {
  const decorators = Array.isArray(funcNode?._meta?.decorators) ? funcNode._meta.decorators : []
  for (const deco of decorators) {
    const segs = extractNameSegments(unwrapDecoratorCall(deco))
    if (!segs) {
      continue
    }
    const dotted = segs.join('.')
    if (dotted === 'classmethod' || dotted === 'builtins.classmethod') {
      return true
    }
  }
  return false
}

/**
 * Resolve parameter name for a positional or keyword argument on a factory call.
 * Shifts positional index by +1 for bound @classmethod factories whose first param is cls.
 * @param factory Factory candidate
 * @param params Factory parameter AST list
 * @param arg Call argument descriptor
 * @returns {string | null} Matched parameter name or null
 */
function resolveFactoryArgParamName(
  factory: ScopedFunctionCandidate,
  params: any[],
  arg: FactoryArgSpec
): string | null {
  if (arg.name) {
    return arg.name
  }
  const offset = isClassMethodFactory(factory.node) && params[0]?.id?.name === 'cls' ? 1 : 0
  const paramName = params[arg.index + offset]?.id?.name
  return typeof paramName === 'string' && paramName.trim() ? paramName : null
}

/**
 * Apply aggregated may-reachability call arguments to descendants of a factory.
 * Uses point-in-time bodyInvalidated and checks intermediate lexical parameter shadowing.
 * @param factory Factory candidate
 * @param paramStatus Map of paramName to { hasMcp, hasCall }
 * @param allCandidates All candidates in the file
 * @param byId Candidate lookup map
 */
function applyAggregatedParamStatus(
  factory: ScopedFunctionCandidate,
  paramStatus: Map<string, { hasMcp: boolean; hasCall: boolean }>,
  allCandidates: ScopedFunctionCandidate[],
  byId: Map<string, ScopedFunctionCandidate>
): void {
  for (const [paramName, status] of paramStatus.entries()) {
    if (!status.hasCall) {
      continue
    }
    for (const nested of allCandidates) {
      if (!isUnshadowedDescendant(nested, factory.candidateId, paramName, byId)) {
        continue
      }
      if (nested.bindings.bodyInvalidated.has(paramName)) {
        continue
      }
      if (status.hasMcp) {
        nested.bindings.boundReceivers.add(paramName)
        markBindingActive(paramName, nested.bindings)
      } else if (!nested.bindings.boundReceivers.has(paramName)) {
        invalidateBinding(paramName, nested.bindings, false)
      }
    }
  }
}

/**
 * Merge a single factory call's arguments into that factory's reachability status map.
 * @param factory Target factory candidate
 * @param params Factory parameter AST list
 * @param args Call argument descriptors
 * @param statusesByFactory Aggregated status map across all calls
 */
function recordCallArgsIntoStatusMap(
  factory: ScopedFunctionCandidate,
  params: any[],
  args: FactoryArgSpec[],
  statusesByFactory: Map<string, Map<string, { hasMcp: boolean; hasCall: boolean }>>
): void {
  if (!statusesByFactory.has(factory.candidateId)) {
    statusesByFactory.set(factory.candidateId, new Map())
  }
  const statusMap = statusesByFactory.get(factory.candidateId)!
  for (const arg of args) {
    const paramName = resolveFactoryArgParamName(factory, params, arg)
    if (!paramName) {
      continue
    }
    const prev = statusMap.get(paramName) || { hasMcp: false, hasCall: false }
    prev.hasCall = true
    if (arg.isMcp) {
      prev.hasMcp = true
    }
    statusMap.set(paramName, prev)
  }
}

/**
 * Apply scoped factory argument forwarding using order-independent may-reachability.
 * @param candidates All candidates in the file
 * @param callRecords Call expressions recorded during traversal
 */
function applyScopedFactoryForwarding(
  candidates: ScopedFunctionCandidate[],
  callRecords: FactoryCallRecord[]
): void {
  const byId = new Map<string, ScopedFunctionCandidate>()
  const statusesByFactory = new Map<string, Map<string, { hasMcp: boolean; hasCall: boolean }>>()
  for (const c of candidates) {
    byId.set(c.candidateId, c)
  }
  for (const call of callRecords) {
    const factory = resolveScopedFactoryTarget(call, candidates)
    const params = Array.isArray(factory?.node?.parameters) ? factory!.node.parameters : null
    if (factory && params) {
      recordCallArgsIntoStatusMap(factory, params, call.args, statusesByFactory)
    }
  }
  for (const [factoryId, statusMap] of statusesByFactory.entries()) {
    const factory = byId.get(factoryId)
    if (factory) {
      applyAggregatedParamStatus(factory, statusMap, candidates, byId)
    }
  }
}

/**
 * Determine whether a decorator AST node registers an MCP tool on a recognized receiver.
 * Accepts both bare MemberAccess (@mcp.tool) and CallExpression (@mcp.tool()).
 * @param decoratorObj Decorator AST node
 * @param state Active binding state for the decorated function
 * @param sourceLinesCache Source line cache for subscript detection
 * @returns {boolean} True when decorator registers an MCP tool on a valid receiver
 */
function isMcpToolDecorator(decoratorObj: any, state: McpBindingState, sourceLinesCache: SourceLinesCache): boolean {
  if (!decoratorObj || typeof decoratorObj !== 'object') {
    return false
  }
  const target = unwrapDecoratorCall(decoratorObj)
  const segments = extractNameSegments(target, sourceLinesCache)
  if (!segments || segments.length < 2) {
    return false
  }
  const propertyName = segments[segments.length - 1]
  if (!MCP_TOOL_DECORATORS.has(propertyName)) {
    return false
  }
  return isKnownMcpReceiver(segments.slice(0, -1), state)
}

/**
 * Check whether a FunctionDefinition AST node has the metadata required for MCP scanning.
 * @param obj FunctionDefinition AST node
 * @returns {boolean} True when eligible for MCP decorator matching
 */
function isCandidateMcpFunction(obj: any): boolean {
  return (
    hasOwn(obj, 'parameters') &&
    hasOwn(obj, '_meta') &&
    Array.isArray(obj._meta?.decorators) &&
    hasOwn(obj, 'id') &&
    hasOwn(obj.id, 'name') &&
    typeof obj.id?.name === 'string'
  )
}

/**
 * Collect scoped MCP candidates, unreachable handler functions, and factory calls for a file.
 * @param body AST top-level statement array
 * @param sourceLinesCache Source line cache
 * @returns {{candidates: ScopedFunctionCandidate[], unreachableHandlers: UnreachableHandlerFunction[]}}
 */
function buildMcpCandidatesForFile(
  body: any,
  sourceLinesCache: SourceLinesCache
): { candidates: ScopedFunctionCandidate[]; unreachableHandlers: UnreachableHandlerFunction[] } {
  const candidates: ScopedFunctionCandidate[] = []
  const unreachableHandlers: UnreachableHandlerFunction[] = []
  const ctx: McpTraversalContext = {
    out: candidates,
    callRecords: [],
    unreachableHandlers,
    visited: new Set<any>(),
    sourceLinesCache,
    nextId: 1,
    tryThrowSnapshots: null,
    tryEarlyExitSnapshots: null,
  }
  collectMcpCandidates(body, createEmptyBindingState(), ctx, 0, false, 'module', null, null)
  applyScopedFactoryForwarding(candidates, ctx.callRecords)
  return { candidates, unreachableHandlers }
}

/**
 * Collect suppressed MCP-style decorator receivers for a single unreachable handler function.
 * @param item Unreachable handler function record
 * @param sourceLinesCache Source line cache
 * @returns {Set<string>} Receiver names to suppress
 */
function collectSuppressedReceiversForNode(
  item: UnreachableHandlerFunction,
  sourceLinesCache: SourceLinesCache
): Set<string> {
  const suppressed = new Set<string>()
  const decorators = Array.isArray(item.node?._meta?.decorators) ? item.node._meta.decorators : []
  for (const deco of decorators) {
    const segs = extractNameSegments(unwrapDecoratorCall(deco), sourceLinesCache)
    if (!segs || segs.length < 2 || !MCP_TOOL_DECORATORS.has(segs[segs.length - 1])) {
      continue
    }
    const receiverSegs = segs.slice(0, -1)
    const receiver = receiverSegs.join('.')
    if (MCP_EXPORTABLE_INVALIDATED_NAMES.has(receiver) || isKnownMcpReceiver(receiverSegs, item.state)) {
      suppressed.add(receiver)
    }
  }
  return suppressed
}

/**
 * Add MCP-style decorator receivers from unreachable except handler functions to the suppression map.
 * @param relFile Normalized relative file path
 * @param unreachableHandlers Functions collected from skipped unreachable except handlers
 * @param sourceLinesCache Source line cache
 * @param result Destination map
 */
function recordUnreachableHandlerSuppressions(
  relFile: string,
  unreachableHandlers: UnreachableHandlerFunction[],
  sourceLinesCache: SourceLinesCache,
  result: Map<string, Set<string>>
): void {
  for (const item of unreachableHandlers) {
    const funcName = item.node?.id?.name
    if (typeof funcName !== 'string') {
      continue
    }
    const suppressed = collectSuppressedReceiversForNode(item, sourceLinesCache)
    if (suppressed.size === 0) {
      continue
    }
    const key = `${relFile}::${funcName}::${item.node.loc?.start?.line ?? ''}`
    const existing = result.get(key) || new Set<string>()
    for (const name of suppressed) {
      existing.add(name)
    }
    result.set(key, existing)
  }
}

/**
 * Record invalidated MCP-specific receiver sets for all candidates inside a single file.
 * Never exports generic non-MCP names like `app` unless previously bound to an MCP receiver.
 * @param relFile Normalized relative file path
 * @param body AST top-level statement array
 * @param sourceLinesCache Source line cache
 * @param result Destination map
 */
function recordInvalidatedTargetsForFile(
  relFile: string,
  body: any,
  sourceLinesCache: SourceLinesCache,
  result: Map<string, Set<string>>
): void {
  const { candidates, unreachableHandlers } = buildMcpCandidatesForFile(body, sourceLinesCache)
  for (const candidate of candidates) {
    if (candidate.bindings.invalidatedReceivers.size === 0 || typeof candidate.node?.id?.name !== 'string') {
      continue
    }
    const exportable = new Set<string>()
    for (const invName of candidate.bindings.invalidatedReceivers) {
      if (MCP_EXPORTABLE_INVALIDATED_NAMES.has(invName) || candidate.bindings.everBoundMcpReceivers.has(invName)) {
        exportable.add(invName)
      }
    }
    if (exportable.size > 0) {
      const key = `${relFile}::${candidate.node.id.name}::${candidate.node.loc?.start?.line ?? ''}`
      result.set(key, exportable)
    }
  }
  recordUnreachableHandlerSuppressions(relFile, unreachableHandlers, sourceLinesCache, result)
}

/**
 * Collect proven invalidated MCP receivers per function location key so default
 * FunctionTool matching does not re-emit decorators on reassigned/shadowed MCP receivers.
 * @param filenameAstObj Map of filename to AST root
 * @param dir Project root directory
 * @returns {Map<string, Set<string>>} Map of "${relFile}::${funcName}::${line}" to invalidated receiver names
 */
function collectInvalidatedMcpDecoratorTargets(filenameAstObj: any, dir: any): Map<string, Set<string>> {
  const result = new Map<string, Set<string>>()
  if (!filenameAstObj || typeof filenameAstObj !== 'object') {
    return result
  }
  const sourceLinesCache: SourceLinesCache = new Map<string, string[] | null>()
  for (const filename in filenameAstObj) {
    if (!hasOwn(filenameAstObj, filename)) {
      continue
    }
    const body = filenameAstObj[filename]?.body
    const relFile = toRelativeFilePath(filename, dir)
    if (body && relFile) {
      recordInvalidatedTargetsForFile(relFile, body, sourceLinesCache, result)
    }
  }
  return result
}

/**
 * Extract MCP tool entrypoints and sources from a single parsed file AST.
 * @param filename Source file path
 * @param body AST top-level statement array
 * @param dir Project root directory
 * @param mcpEntryPointArray Output entrypoint array
 * @param mcpEntryPointSourceArray Output taint source array
 * @param sourceLinesCache Source line cache
 */
function collectMcpEntriesFromFile(
  filename: string,
  body: any,
  dir: any,
  mcpEntryPointArray: any[],
  mcpEntryPointSourceArray: any[],
  sourceLinesCache: SourceLinesCache
): void {
  const shortFileName = toRelativeFilePath(filename, dir)
  if (!shortFileName) {
    return
  }

  const { candidates } = buildMcpCandidatesForFile(body, sourceLinesCache)
  for (const candidate of candidates) {
    const { node: obj, inClass, bindings } = candidate
    if (!isCandidateMcpFunction(obj)) {
      continue
    }
    const funcName = obj.id.name
    if (!obj._meta.decorators.some((decoratorObj: any) => isMcpToolDecorator(decoratorObj, bindings, sourceLinesCache))) {
      continue
    }
    const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
    entryPoint.filePath = shortFileName
    entryPoint.functionName = funcName
    entryPoint.attribute = 'MCPTool'
    entryPoint.funcLocStart = obj.loc?.start?.line as number | undefined
    entryPoint.funcLocEnd = obj.loc?.end?.line as number | undefined
    entryPoint.skipDecorators = true
    mcpEntryPointArray.push(entryPoint)

    if (config.entryPointAndSourceAtSameTime) {
      const paramSourceArray = collectDecoratorParamSources(filename, funcName, obj, inClass, sourceLinesCache)
      if (paramSourceArray.length > 0) {
        mcpEntryPointSourceArray.push(...paramSourceArray)
      }
    }
  }
}

/**
 * Find MCP tool entrypoints and parameter taint sources across parsed Python ASTs.
 * @param filenameAstObj Map of filename to AST root
 * @param dir Project root directory
 * @returns {{mcpEntryPointArray: *[], mcpEntryPointSourceArray: *[]}}
 */
function findMcpEntryPointAndSource(filenameAstObj: any, dir: any) {
  const mcpEntryPointArray: any[] = []
  const mcpEntryPointSourceArray: any[] = []
  if (!filenameAstObj || typeof filenameAstObj !== 'object') {
    return { mcpEntryPointArray, mcpEntryPointSourceArray }
  }
  const sourceLinesCache: SourceLinesCache = new Map<string, string[] | null>()

  for (const filename in filenameAstObj) {
    if (!hasOwn(filenameAstObj, filename)) {
      continue
    }
    const body = filenameAstObj[filename]?.body
    if (!body) {
      continue
    }
    collectMcpEntriesFromFile(filename, body, dir, mcpEntryPointArray, mcpEntryPointSourceArray, sourceLinesCache)
  }

  return { mcpEntryPointArray, mcpEntryPointSourceArray }
}

export = {
  findMcpEntryPointAndSource,
  collectInvalidatedMcpDecoratorTargets,
}
