import type { AssignmentExpression, FunctionDefinition, Node, VariableDeclaration } from '../../../../types/uast'
import type { BindingRole } from './sails-utils'
import {
  INPUTS_ROLE,
  MAX_AST_WALK_DEPTH,
  NO_ROLE,
  REQ_ROLE,
  extractAccessChain,
  extractSpan,
  formatSpanKey,
  isArrowFunctionFromSource,
  isAssignmentExpression,
  isCallExpression,
  isFunctionDefinition,
  isIdentifier,
  isMemberAccess,
  isThisExpression,
  isVariableDeclaration,
  joinRoles,
} from './sails-utils'

interface ScopeFrame {
  parent: ScopeFrame | null
  bindings: Map<string, BindingRole>
  skipperUpstreams: Set<string>
  skipperFiles: Set<string>
  isFunctionBoundary: boolean
  thisAllowed: boolean
}

interface WalkContext {
  validReqRootSpans: Set<string>
  validInputsRootSpans: Set<string>
  validThisSpans: Set<string>
  skipperUpstreamSpans: Set<string>
  skipperFilesRootSpans: Set<string>
  activeNodes: Set<Node>
  emitEnabled: boolean
  sourceText?: string
}

interface FlowState {
  breakFrames?: ScopeFrame[]
  continueFrames?: ScopeFrame[]
  throwSnapshots?: ScopeFrame[]
  exitSnapshots?: ScopeFrame[]
}

export interface SailsHandlerBindings {
  validReqRootSpans: Set<string>
  validInputsRootSpans: Set<string>
  validThisSpans: Set<string>
  skipperUpstreamSpans: Set<string>
  skipperFilesRootSpans: Set<string>
}

const SKIPPED_NODE_KEYS = new Set(['loc', 'parent', '_meta'])
const BLOCK_LIKE_TYPES = new Set(['ScopedStatement', 'BlockStatement'])
const LOOP_TYPES = new Set(['ForStatement', 'WhileStatement', 'DoWhileStatement', 'RangeStatement'])

/**
 * Create a lexical scope frame for Sails binding tracking.
 * @param parent Parent frame or null for handler root
 * @param isFunctionBoundary True when assignments must not escape this frame
 * @param thisAllowed True when `this.req` refers to the Actions2 action context
 * @returns {ScopeFrame} New lexical scope frame
 */
function createScopeFrame(parent: ScopeFrame | null, isFunctionBoundary: boolean, thisAllowed: boolean): ScopeFrame {
  return {
    parent,
    bindings: new Map<string, BindingRole>(),
    skipperUpstreams: new Set<string>(),
    skipperFiles: new Set<string>(),
    isFunctionBoundary,
    thisAllowed,
  }
}

/**
 * Deep-clone a scope frame chain so divergent branches mutate isolated bindings.
 * @param frame Frame to clone
 * @returns {ScopeFrame} Cloned scope frame chain
 */
function cloneFrame(frame: ScopeFrame): ScopeFrame {
  return {
    parent: frame.parent ? cloneFrame(frame.parent) : null,
    bindings: new Map<string, BindingRole>(frame.bindings),
    skipperUpstreams: new Set<string>(frame.skipperUpstreams),
    skipperFiles: new Set<string>(frame.skipperFiles),
    isFunctionBoundary: frame.isFunctionBoundary,
    thisAllowed: frame.thisAllowed,
  }
}

/**
 * Collect frames from innermost up to the enclosing function boundary.
 * @param frame Starting frame
 * @returns {ScopeFrame[]} Aligned frame chain
 */
function collectFramesToBoundary(frame: ScopeFrame): ScopeFrame[] {
  const result: ScopeFrame[] = []
  let cur: ScopeFrame | null = frame
  while (cur) {
    result.push(cur)
    if (cur.isFunctionBoundary) break
    cur = cur.parent
  }
  return result
}

/**
 * Collect the union of binding names across a list of scope frames.
 * @param frames Scope frames to inspect
 * @returns {Set<string>} Union of binding names
 */
function collectFrameKeys(frames: ScopeFrame[]): Set<string> {
  const keys = new Set<string>()
  for (const f of frames) {
    for (const k of f.bindings.keys()) keys.add(k)
  }
  return keys
}

/**
 * Compute the conservative merged binding map for aligned branch frames, preserving dual roles.
 * @param frames Aligned scope frames
 * @returns {Map<string, BindingRole>} Merged binding map
 */
function computeMergedBindings(frames: ScopeFrame[]): Map<string, BindingRole> {
  const merged = new Map<string, BindingRole>()
  for (const k of collectFrameKeys(frames)) {
    let role: BindingRole = NO_ROLE
    for (const f of frames) {
      const val = f.bindings.get(k)
      if (val !== undefined) role = joinRoles(role, val)
    }
    merged.set(k, role)
  }
  return merged
}

/**
 * Compute union of tracked Skipper upstream alias names across aligned frames.
 * @param frames Aligned scope frames
 * @returns {Set<string>} Union of upstream alias names
 */
function computeMergedUpstreams(frames: ScopeFrame[]): Set<string> {
  const merged = new Set<string>()
  for (const f of frames) {
    for (const name of f.skipperUpstreams) merged.add(name)
  }
  return merged
}

/**
 * Compute union of tracked Skipper files alias names across aligned frames.
 * @param frames Aligned scope frames
 * @returns {Set<string>} Union of Skipper files alias names
 */
function computeMergedSkipperFiles(frames: ScopeFrame[]): Set<string> {
  const merged = new Set<string>()
  for (const f of frames) {
    for (const name of f.skipperFiles) merged.add(name)
  }
  return merged
}

/**
 * Merge binding roles from reachable branch frames into `target` symmetrically.
 * Aligns chains from the enclosing function boundary (root-first) so snapshots captured
 * at different block nesting depths (e.g. `break`/`throw` inside nested loops/try) merge accurately.
 * @param target Destination frame
 * @param branches Reachable branch frames
 * @param includeTarget True when pre-existing target state is also reachable
 */
function mergeFrames(target: ScopeFrame, branches: ScopeFrame[], includeTarget: boolean): void {
  if (branches.length === 0) return
  const targetChain = collectFramesToBoundary(target).reverse()
  const branchChains = branches.map((b) => collectFramesToBoundary(b).reverse())
  for (let idx = 0; idx < targetChain.length; idx++) {
    const dest = targetChain[idx]
    const allFrames: ScopeFrame[] = includeTarget ? [dest] : []
    for (const chain of branchChains) {
      if (chain[idx]) allFrames.push(chain[idx])
    }
    dest.bindings = computeMergedBindings(allFrames)
    dest.skipperUpstreams = computeMergedUpstreams(allFrames)
    dest.skipperFiles = computeMergedSkipperFiles(allFrames)
  }
}

/**
 * Walk up `blockDepth` enclosing block frames to capture the outer continuation state.
 * @param frame Current inner frame
 * @param blockDepth Number of block levels to unwind
 * @returns {ScopeFrame} Unwound enclosing frame
 */
function unwindBlockDepth(frame: ScopeFrame, blockDepth: number): ScopeFrame {
  let cur = frame
  for (let i = 0; i < blockDepth; i++) {
    if (!cur.parent || cur.isFunctionBoundary) break
    cur = cur.parent
  }
  return cur
}

/**
 * Resolve the nearest lexical binding role for an identifier name.
 * @param frame Starting scope frame
 * @param name Identifier name
 * @returns {BindingRole} Active binding role mask
 */
function lookupBinding(frame: ScopeFrame, name: string): BindingRole {
  let cur: ScopeFrame | null = frame
  while (cur) {
    const found = cur.bindings.get(name)
    if (found !== undefined) return found
    cur = cur.parent
  }
  return NO_ROLE
}

/**
 * Check whether an identifier currently aliases a Skipper `req.file(...)` Upstream object.
 * @param frame Starting scope frame
 * @param name Identifier name
 * @returns {boolean} True when name holds a Skipper Upstream
 */
function isSkipperUpstreamAlias(frame: ScopeFrame, name: string): boolean {
  let cur: ScopeFrame | null = frame
  while (cur) {
    if (cur.bindings.has(name)) return cur.skipperUpstreams.has(name)
    cur = cur.parent
  }
  return false
}

/**
 * Find the scope frame owning a binding without crossing a function boundary.
 * @param frame Starting scope frame
 * @param name Identifier name
 * @returns {ScopeFrame | undefined} Owning frame within current function boundary
 */
function findOwningFrameInFunction(frame: ScopeFrame, name: string): ScopeFrame | undefined {
  let cur: ScopeFrame | null = frame
  while (cur) {
    if (cur.bindings.has(name)) return cur
    if (cur.isFunctionBoundary) return undefined
    cur = cur.parent
  }
  return undefined
}

/**
 * Return the parameter identifier name from a FunctionDefinition parameter node.
 * @param param Parameter AST node
 * @returns {string | undefined} Parameter name if simple identifier
 */
function getParamName(param: Node | undefined): string | undefined {
  if (!param) return undefined
  if (isIdentifier(param)) return param.name
  if (isVariableDeclaration(param) && isIdentifier(param.id)) return param.id.name
  return undefined
}

/**
 * Check whether an object looks like a traversable AST node.
 * @param value Candidate property value
 * @returns {boolean} True when value is an AST node
 */
function isAstNode(value: unknown): value is Node {
  return Boolean(value && typeof value === 'object' && typeof (value as { type?: unknown }).type === 'string')
}

/**
 * Check whether a CallExpression is `req.file(...)` or `this.req.file(...)` on a live request receiver.
 * @param node Candidate CallExpression node
 * @param frame Active scope frame
 * @returns {boolean} True when the call returns a Skipper Upstream object
 */
function isReqFileCallNode(node: Node | undefined, frame: ScopeFrame): boolean {
  if (!isCallExpression(node) || !isMemberAccess(node.callee)) return false
  const chain = extractAccessChain(node.callee)
  if (!chain || chain.segments[chain.segments.length - 1] !== 'file') return false
  if (chain.rootType === 'identifier' && chain.segments.length === 1) {
    return lookupBinding(frame, chain.rootName).isReq
  }
  if (chain.rootType === 'this' && chain.segments.length === 2 && chain.segments[0] === 'req') {
    return frame.thisAllowed
  }
  return false
}

/**
 * Classify an RHS expression into a BindingRole, preserving dual roles across ternaries.
 * @param rhs Expression node on RHS of declaration or assignment
 * @param frame Active lexical scope frame
 * @param depth Current recursion depth
 * @returns {BindingRole} Resulting binding role bitmask
 */
function classifyRhsBinding(rhs: Node | undefined, frame: ScopeFrame, depth = 0): BindingRole {
  if (!rhs || depth > MAX_AST_WALK_DEPTH) return NO_ROLE
  if (isIdentifier(rhs)) return lookupBinding(frame, rhs.name)
  if (isMemberAccess(rhs) && frame.thisAllowed) {
    const chain = extractAccessChain(rhs)
    if (chain && chain.rootType === 'this' && chain.segments.length === 1 && chain.segments[0] === 'req') {
      return REQ_ROLE
    }
  }
  if ((rhs as { type: string }).type === 'ConditionalExpression') {
    const cond = rhs as { consequent?: Node; alternative?: Node }
    return joinRoles(
      classifyRhsBinding(cond.consequent, frame, depth + 1),
      classifyRhsBinding(cond.alternative, frame, depth + 1)
    )
  }
  return NO_ROLE
}

/**
 * Check whether an identifier currently aliases a Skipper uploaded `files` array from `upload((err, files) => ...)`.
 * @param frame Starting scope frame
 * @param name Identifier name
 * @returns {boolean} True when name holds a Skipper uploaded files array
 */
function isSkipperFilesAlias(frame: ScopeFrame, name: string): boolean {
  let cur: ScopeFrame | null = frame
  while (cur) {
    if (cur.bindings.has(name)) return cur.skipperFiles.has(name)
    cur = cur.parent
  }
  return false
}

/**
 * Check whether a CallExpression is `<upstream>.upload(cb)` or `<upstream>.upload(options, cb)`.
 * @param node Candidate CallExpression node
 * @param frame Active scope frame
 * @returns {FunctionDefinition | undefined} Upload callback FunctionDefinition if matched
 */
function matchSkipperUploadCallback(node: Node, frame: ScopeFrame): FunctionDefinition | undefined {
  if (!isCallExpression(node) || !isMemberAccess(node.callee)) return undefined
  const prop = node.callee.property
  if (!isIdentifier(prop) || prop.name !== 'upload') return undefined
  const receiver = node.callee.object
  const isUpstream =
    isReqFileCallNode(receiver, frame) || (isIdentifier(receiver) && isSkipperUpstreamAlias(frame, receiver.name))
  if (!isUpstream) return undefined
  const args = node.arguments || []
  if (isFunctionDefinition(args[0])) return args[0]
  if (isFunctionDefinition(args[1])) return args[1]
  return undefined
}

/**
 * Record an identifier span into `validReqRootSpans`, `validInputsRootSpans`, `skipperUpstreamSpans`, or `skipperFilesRootSpans`.
 * @param node Identifier AST node
 * @param frame Active lexical scope frame
 * @param ctx Span collection context
 */
function recordIdentifierSpan(node: Node, frame: ScopeFrame, ctx: WalkContext): void {
  if (!ctx.emitEnabled || !isIdentifier(node)) return
  const span = extractSpan(node.loc)
  if (!span) return
  const key = formatSpanKey(span)
  const role = lookupBinding(frame, node.name)
  if (role.isReq) ctx.validReqRootSpans.add(key)
  if (role.isInputs) ctx.validInputsRootSpans.add(key)
  if (isSkipperUpstreamAlias(frame, node.name)) ctx.skipperUpstreamSpans.add(key)
  if (isSkipperFilesAlias(frame, node.name)) ctx.skipperFilesRootSpans.add(key)
}

/**
 * Record a `ThisExpression` span when emission is enabled and `this` refers to Actions2 context.
 * @param node Candidate ThisExpression node
 * @param frame Active lexical scope frame
 * @param ctx Span collection context
 */
function recordThisSpan(node: Node, frame: ScopeFrame, ctx: WalkContext): void {
  if (!ctx.emitEnabled || !isThisExpression(node) || !frame.thisAllowed) return
  const span = extractSpan(node.loc)
  if (span) ctx.validThisSpans.add(formatSpanKey(span))
}

/**
 * Shadow named hoisted function declarations in the owning function frame.
 * @param stmts Statement list to scan
 * @param frame Handler root frame
 */
function seedHoistedFunctionNames(stmts: Node[], frame: ScopeFrame): void {
  for (const stmt of stmts) {
    if (isFunctionDefinition(stmt)) {
      const idName = isIdentifier(stmt.id) ? stmt.id.name : stmt.name
      if (idName) frame.bindings.set(idName, NO_ROLE)
    }
  }
}

/**
 * Unwrap a function body into a flat statement list with cycle and depth guards.
 * Returns `[]` on cyclic ASTs or excessive nesting depth.
 * @param body FunctionDefinition body node
 * @returns {Node[]} Statements inside the function body
 */
function unwrapBodyStatements(body: Node): Node[] {
  const visited = new Set<Node>()
  let cur: Node = body
  let depth = 0
  while (BLOCK_LIKE_TYPES.has((cur as { type: string }).type)) {
    if (depth > MAX_AST_WALK_DEPTH || visited.has(cur)) return []
    visited.add(cur)
    depth++
    const inner = (cur as { body?: unknown }).body
    if (Array.isArray(inner)) {
      if (inner.includes(cur)) return []
      const stmts = inner.filter(isAstNode) as Node[]
      if (stmts.length === 1 && BLOCK_LIKE_TYPES.has((stmts[0] as { type: string }).type)) {
        ;[cur] = stmts
        continue
      }
      return stmts
    }
    if (isAstNode(inner)) {
      cur = inner
      continue
    }
    return []
  }
  return [cur]
}

/**
 * Normalize a switch clause or catch parameter field into an array of AST nodes.
 * @param field Single node, array of nodes, or undefined
 * @returns {Node[]} Normalized node array
 */
function toNodeArray(field: Node | Node[] | undefined): Node[] {
  if (!field) return []
  return Array.isArray(field) ? field : [field]
}

/**
 * Check whether an AST subtree may throw at runtime (call, new, member access, or throw).
 * @param node Candidate AST node
 * @param depth Current depth
 * @param visited Cycle-guard set
 * @returns {boolean} True when node may throw
 */
function mayThrowNode(node: unknown, depth = 0, visited = new Set<object>()): boolean {
  if (depth > 16 || !node || typeof node !== 'object' || visited.has(node)) return false
  visited.add(node)
  const { type } = node as { type?: string }
  if (type === 'CallExpression' || type === 'NewExpression' || type === 'MemberAccess' || type === 'ThrowStatement') {
    return true
  }
  for (const key of Object.keys(node)) {
    if (SKIPPED_NODE_KEYS.has(key)) continue
    const val = (node as Record<string, unknown>)[key]
    if (Array.isArray(val)) {
      if (val.some((child) => mayThrowNode(child, depth + 1, visited))) return true
    } else if (mayThrowNode(val, depth + 1, visited)) {
      return true
    }
  }
  return false
}

/**
 * Evaluator class encapsulating branch-sensitive AST traversal and flow evaluation.
 */
class SailsFlowEvaluator {
  private readonly ctx: WalkContext

  /**
   * Create a flow evaluator bound to a WalkContext.
   * @param ctx WalkContext holding output span sets and cycle tracking
   */
  constructor(ctx: WalkContext) {
    this.ctx = ctx
  }

  /**
   * Evaluate a sequence of statements sequentially, stopping once normal flow terminates.
   * @param stmts Statement list
   * @param frame Active continuation frame
   * @param flow Flow snapshot collector
   * @param depth Recursion depth
   * @param blockDepth Enclosing block depth relative to switch/try
   * @returns {boolean} True when normal flow definitely terminates
   */
  evalSequence(stmts: Node[], frame: ScopeFrame, flow: FlowState, depth: number, blockDepth: number): boolean {
    for (const stmt of stmts) {
      if (this.evalStmt(stmt, frame, flow, depth + 1, blockDepth)) return true
    }
    return false
  }

  /**
   * Record a pre-statement throw snapshot when inside a `try` and `stmt` may throw.
   * @param stmt Statement AST node
   * @param stmtType Node type string
   * @param frame Active frame
   * @param flow Flow snapshot collector
   * @param blockDepth Enclosing block depth
   */
  private captureIntermediateThrow(
    stmt: Node,
    stmtType: string,
    frame: ScopeFrame,
    flow: FlowState,
    blockDepth: number
  ): void {
    if (!flow.throwSnapshots || stmtType === 'ThrowStatement' || BLOCK_LIKE_TYPES.has(stmtType)) return
    if (
      stmtType === 'IfStatement' ||
      stmtType === 'SwitchStatement' ||
      stmtType === 'TryStatement' ||
      LOOP_TYPES.has(stmtType)
    ) {
      return
    }
    if (mayThrowNode(stmt)) {
      flow.throwSnapshots.push(cloneFrame(unwindBlockDepth(frame, blockDepth)))
    }
  }

  /**
   * Evaluate a single statement with branch-sensitive termination and snapshot tracking.
   * @param stmt Statement AST node
   * @param frame Active continuation frame
   * @param flow Flow snapshot collector
   * @param depth Recursion depth
   * @param blockDepth Enclosing block depth relative to switch/try
   * @returns {boolean} True when normal flow definitely terminates
   */
  evalStmt(stmt: Node, frame: ScopeFrame, flow: FlowState, depth: number, blockDepth: number): boolean {
    if (depth > MAX_AST_WALK_DEPTH || this.ctx.activeNodes.has(stmt)) return false
    this.ctx.activeNodes.add(stmt)
    try {
      const stmtType = (stmt as { type: string }).type
      this.captureIntermediateThrow(stmt, stmtType, frame, flow, blockDepth)
      if (stmtType === 'ReturnStatement' || stmtType === 'ThrowStatement') {
        return this.evalReturnOrThrow(stmt, stmtType === 'ReturnStatement', frame, flow, depth, blockDepth)
      }
      if (stmtType === 'BreakStatement') {
        if (flow.breakFrames) flow.breakFrames.push(cloneFrame(unwindBlockDepth(frame, blockDepth)))
        return true
      }
      if (stmtType === 'ContinueStatement') {
        if (flow.continueFrames) flow.continueFrames.push(cloneFrame(unwindBlockDepth(frame, blockDepth)))
        return true
      }
      const compound = this.evalCompoundStmt(stmt, stmtType, frame, flow, depth, blockDepth)
      if (compound !== undefined) return compound
      this.walkExprInner(stmt, frame, depth + 1)
      return false
    } finally {
      this.ctx.activeNodes.delete(stmt)
    }
  }

  /**
   * Evaluate compound control-flow statements.
   * @param stmt Statement AST node
   * @param stmtType Node type string
   * @param frame Active frame
   * @param flow Flow snapshot collector
   * @param depth Recursion depth
   * @param blockDepth Enclosing block depth
   * @returns {boolean | undefined} Termination boolean if handled, else undefined
   */
  private evalCompoundStmt(
    stmt: Node,
    stmtType: string,
    frame: ScopeFrame,
    flow: FlowState,
    depth: number,
    blockDepth: number
  ): boolean | undefined {
    if (BLOCK_LIKE_TYPES.has(stmtType)) {
      const blockFrame = createScopeFrame(frame, false, frame.thisAllowed)
      const { body } = stmt as { body?: unknown }
      const stmts = Array.isArray(body) ? (body.filter(isAstNode) as Node[]) : []
      return this.evalSequence(stmts, blockFrame, flow, depth, blockDepth + 1)
    }
    if (stmtType === 'IfStatement') return this.evalIf(stmt, frame, flow, depth, blockDepth)
    if (stmtType === 'SwitchStatement') return this.evalSwitch(stmt, frame, flow, depth, blockDepth)
    if (stmtType === 'TryStatement') return this.evalTry(stmt, frame, flow, depth)
    if (LOOP_TYPES.has(stmtType)) {
      this.evalLoop(stmt, stmtType, frame, flow, depth)
      return false
    }
    return undefined
  }

  /**
   * Evaluate `ReturnStatement` or `ThrowStatement` and record exit/throw snapshots.
   * @param stmt Return or throw node
   * @param isReturn True for return, false for throw
   * @param frame Active frame
   * @param flow Flow snapshot collector
   * @param depth Recursion depth
   * @param blockDepth Enclosing block depth
   * @returns {boolean} Always true (terminates normal path)
   */
  private evalReturnOrThrow(
    stmt: Node,
    isReturn: boolean,
    frame: ScopeFrame,
    flow: FlowState,
    depth: number,
    blockDepth: number
  ): boolean {
    const { argument } = stmt as { argument?: Node }
    if (argument) this.walkExpr(argument, frame, depth + 1)
    const snap = cloneFrame(unwindBlockDepth(frame, blockDepth))
    if (isReturn) {
      if (flow.exitSnapshots) flow.exitSnapshots.push(snap)
    } else if (flow.throwSnapshots) {
      flow.throwSnapshots.push(snap)
    }
    return true
  }

  /**
   * Evaluate `IfStatement` with symmetric branch merging and termination exclusion.
   * @param stmt IfStatement AST node
   * @param frame Pre-if frame
   * @param flow Flow snapshot collector
   * @param depth Recursion depth
   * @param blockDepth Enclosing block depth
   * @returns {boolean} True when both branches definitely terminate
   */
  private evalIf(stmt: Node, frame: ScopeFrame, flow: FlowState, depth: number, blockDepth: number): boolean {
    const ifNode = stmt as { test?: Node; consequent?: Node; alternative?: Node }
    if (flow.throwSnapshots && ifNode.test && mayThrowNode(ifNode.test)) {
      flow.throwSnapshots.push(cloneFrame(unwindBlockDepth(frame, blockDepth)))
    }
    if (ifNode.test) this.walkExpr(ifNode.test, frame, depth + 1)

    const consFrame = cloneFrame(frame)
    const consTerm = ifNode.consequent
      ? this.evalStmt(ifNode.consequent, consFrame, flow, depth + 1, blockDepth)
      : false

    const altFrame = cloneFrame(frame)
    const altTerm = ifNode.alternative
      ? this.evalStmt(ifNode.alternative, altFrame, flow, depth + 1, blockDepth)
      : false

    const reachable: ScopeFrame[] = []
    if (!consTerm) reachable.push(consFrame)
    if (!altTerm) reachable.push(altFrame)
    if (reachable.length === 0) return true
    mergeFrames(frame, reachable, false)
    return false
  }

  /**
   * Evaluate one switch case clause on a cloned frame merged with any incoming fallthrough.
   * @param clause Switch clause AST descriptor
   * @param clause.test Optional case test expression
   * @param clause.body Optional clause body statement(s)
   * @param baseFrame Pre-switch frame
   * @param fallthrough Prior non-terminating clause frame or null
   * @param swFlow Switch flow collector
   * @param depth Recursion depth
   * @returns {ScopeFrame | null} Fallthrough frame if clause does not terminate
   */
  private evalSwitchClause(
    clause: { test?: Node | null; body?: Node | Node[] },
    baseFrame: ScopeFrame,
    fallthrough: ScopeFrame | null,
    swFlow: FlowState,
    depth: number
  ): ScopeFrame | null {
    // Evaluate case test on pre-switch searchFrame so prior clause fallthrough never leaks into test throws.
    const searchFrame = cloneFrame(baseFrame)
    if (swFlow.throwSnapshots && clause.test && mayThrowNode(clause.test)) {
      swFlow.throwSnapshots.push(cloneFrame(searchFrame))
    }
    if (clause.test) this.walkExpr(clause.test, searchFrame, depth + 1)
    const bodyFrame = cloneFrame(searchFrame)
    if (fallthrough) mergeFrames(bodyFrame, [fallthrough], true)
    const term = this.evalSequence(toNodeArray(clause.body), bodyFrame, swFlow, depth + 1, 0)
    return term ? null : bodyFrame
  }

  /**
   * Evaluate `SwitchStatement` with fallthrough, break capture, and default handling.
   * @param stmt SwitchStatement AST node
   * @param frame Pre-switch frame
   * @param flow Flow snapshot collector
   * @param depth Recursion depth
   * @param blockDepth Enclosing block depth
   * @returns {boolean} True when all switch paths terminate without breaking
   */
  private evalSwitch(stmt: Node, frame: ScopeFrame, flow: FlowState, depth: number, blockDepth: number): boolean {
    const sw = stmt as { discriminant?: Node; cases?: Array<{ test?: Node | null; body?: Node | Node[] }> }
    if (sw.discriminant) this.walkExpr(sw.discriminant, frame, depth + 1)
    if (flow.throwSnapshots && sw.discriminant && mayThrowNode(sw.discriminant)) {
      flow.throwSnapshots.push(cloneFrame(unwindBlockDepth(frame, blockDepth)))
    }

    const swFlow: FlowState = {
      breakFrames: [],
      continueFrames: flow.continueFrames,
      throwSnapshots: flow.throwSnapshots,
      exitSnapshots: flow.exitSnapshots,
    }
    let fallthrough: ScopeFrame | null = null
    let hasDefault = false
    for (const clause of sw.cases || []) {
      if (!clause.test) hasDefault = true
      fallthrough = this.evalSwitchClause(clause, frame, fallthrough, swFlow, depth)
    }
    const exits = swFlow.breakFrames || []
    if (fallthrough) exits.push(fallthrough)
    if (exits.length === 0 && hasDefault) return true
    mergeFrames(frame, exits, !hasDefault)
    return false
  }

  /**
   * Walk optional loop header nodes (`key`, `value`, `test`), capturing a throw snapshot
   * before a potentially throwing pre-test condition.
   * @param loop Loop AST node fields
   * @param loop.key Optional RangeStatement key variable
   * @param loop.value Optional RangeStatement value variable
   * @param loop.test Optional loop condition expression
   * @param bodyFrame Loop body frame
   * @param isDoWhile True for post-test loops
   * @param depth Recursion depth
   * @param flow Enclosing flow snapshot collector
   */
  private walkLoopHeader(
    loop: { key?: Node; value?: Node; test?: Node },
    bodyFrame: ScopeFrame,
    isDoWhile: boolean,
    depth: number,
    flow: FlowState
  ): void {
    if (loop.key) this.walkExpr(loop.key, bodyFrame, depth + 1)
    if (loop.value) this.walkExpr(loop.value, bodyFrame, depth + 1)
    if (!isDoWhile && loop.test) {
      if (flow.throwSnapshots && mayThrowNode(loop.test)) flow.throwSnapshots.push(cloneFrame(bodyFrame))
      this.walkExpr(loop.test, bodyFrame, depth + 1)
    }
  }

  /**
   * Advance a single loop continuation frame through `update` and `test` (both post-test do-while
   * and pre-test next-iteration condition checks), capturing throw snapshots when either can throw.
   * @param cont Continuation frame
   * @param loop Loop AST fields
   * @param loop.update Optional loop update expression
   * @param loop.test Optional loop condition expression
   * @param isDoWhile True for post-test loops
   * @param depth Recursion depth
   * @param flow Enclosing flow snapshot collector
   */
  private advanceLoopContinuation(
    cont: ScopeFrame,
    loop: { update?: Node; test?: Node },
    isDoWhile: boolean,
    depth: number,
    flow: FlowState
  ): void {
    if (loop.update) {
      if (flow.throwSnapshots && mayThrowNode(loop.update)) flow.throwSnapshots.push(cloneFrame(cont))
      this.walkExpr(loop.update, cont, depth + 1)
    }
    if (loop.test) {
      if (flow.throwSnapshots && mayThrowNode(loop.test)) flow.throwSnapshots.push(cloneFrame(cont))
      if (isDoWhile) this.walkExpr(loop.test, cont, depth + 1)
    }
  }

  /**
   * Evaluate a loop statement while preserving zero-iteration paths and advancing `continue` through `update`.
   * @param stmt Loop AST node
   * @param stmtType Node type string
   * @param frame Pre-loop frame
   * @param flow Flow snapshot collector
   * @param depth Recursion depth
   */
  private evalLoop(stmt: Node, stmtType: string, frame: ScopeFrame, flow: FlowState, depth: number): void {
    const loop = stmt as {
      init?: Node
      test?: Node
      update?: Node
      right?: Node
      key?: Node
      value?: Node
      body?: Node
      isPostTest?: boolean
    }
    if (loop.init) {
      if (flow.throwSnapshots && mayThrowNode(loop.init)) flow.throwSnapshots.push(cloneFrame(frame))
      this.walkExpr(loop.init, frame, depth + 1)
    }
    if (loop.right) {
      if (flow.throwSnapshots && mayThrowNode(loop.right)) flow.throwSnapshots.push(cloneFrame(frame))
      this.walkExpr(loop.right, frame, depth + 1)
    }

    const isDoWhile = stmtType === 'DoWhileStatement' || Boolean(loop.isPostTest)
    const bodyFrame = cloneFrame(frame)
    const loopFlow: FlowState = {
      breakFrames: [],
      continueFrames: [],
      throwSnapshots: flow.throwSnapshots,
      exitSnapshots: flow.exitSnapshots,
    }
    this.walkLoopHeader(loop, bodyFrame, isDoWhile, depth, flow)
    const term = loop.body ? this.evalStmt(loop.body, bodyFrame, loopFlow, depth + 1, 0) : false
    const advancedContinues: ScopeFrame[] = []
    for (const cont of loopFlow.continueFrames || []) {
      const cFrame = cloneFrame(cont)
      this.advanceLoopContinuation(cFrame, loop, isDoWhile, depth, flow)
      advancedContinues.push(cFrame)
    }
    if (!term) this.advanceLoopContinuation(bodyFrame, loop, isDoWhile, depth, flow)

    const afterFrames: ScopeFrame[] = [...(loopFlow.breakFrames || []), ...advancedContinues]
    if (!term) afterFrames.push(bodyFrame)
    mergeFrames(frame, afterFrames, !isDoWhile)
  }

  /**
   * Evaluate `TryStatement` with intermediate throw snapshots, isolated catch shadowing, and silent finally channels.
   * @param stmt TryStatement AST node
   * @param frame Pre-try frame
   * @param flow Flow snapshot collector
   * @param depth Recursion depth
   * @returns {boolean} True when normal flow after try/catch/finally definitely terminates
   */
  private evalTry(stmt: Node, frame: ScopeFrame, flow: FlowState, depth: number): boolean {
    const tryNode = stmt as {
      body?: Node
      handlers?: Array<{ parameter?: Node | Node[]; body?: Node }>
      finalizer?: Node
    }
    const localThrows: ScopeFrame[] = []
    const localExits: ScopeFrame[] = []
    const localBreaks: ScopeFrame[] = []
    const localContinues: ScopeFrame[] = []
    const tryFlow: FlowState = {
      throwSnapshots: localThrows,
      exitSnapshots: localExits,
      breakFrames: localBreaks,
      continueFrames: localContinues,
    }

    const tryFrame = cloneFrame(frame)
    // Anchor blockDepth to 0 inside try so unwinding nested blocks never crosses try-entry.
    const tryTerm = tryNode.body ? this.evalStmt(tryNode.body, tryFrame, tryFlow, depth + 1, 0) : false
    const handlers = tryNode.handlers || []
    const caught = this.evalCatchHandlers(
      handlers,
      frame,
      localThrows,
      tryFrame,
      tryTerm,
      { exits: localExits, breaks: localBreaks, continues: localContinues },
      depth
    )
    const unhandledThrows = handlers.length > 0 ? caught.catchThrows : localThrows
    const abn = {
      throws: unhandledThrows,
      exits: localExits,
      breaks: localBreaks,
      continues: localContinues,
    }

    if (!tryNode.finalizer) {
      if (!caught.postTerm && caught.normalAfter.length > 0) mergeFrames(frame, caught.normalAfter, false)
      this.propagateAbnormal(flow, abn)
      return caught.postTerm
    }
    return this.evalFinally(tryNode.finalizer, frame, caught, abn, flow, depth)
  }

  /**
   * Evaluate all catch clauses against captured intermediate throw snapshots from `try`.
   * @param handlers CatchClause list
   * @param baseFrame Pre-try frame
   * @param localThrows Captured throw snapshots
   * @param tryFrame Post-try normal frame
   * @param tryTerm Whether try body definitely terminated
   * @param shared Shared exit/break/continue snapshot lists
   * @param shared.exits Early-return snapshot list
   * @param shared.breaks Break snapshot list
   * @param shared.continues Continue snapshot list
   * @param depth Recursion depth
   * @returns {{ normalAfter: ScopeFrame[]; postTerm: boolean; catchThrows: ScopeFrame[] }} Catch summary
   */
  private evalCatchHandlers(
    handlers: Array<{ parameter?: Node | Node[]; body?: Node }>,
    baseFrame: ScopeFrame,
    localThrows: ScopeFrame[],
    tryFrame: ScopeFrame,
    tryTerm: boolean,
    shared: { exits: ScopeFrame[]; breaks: ScopeFrame[]; continues: ScopeFrame[] },
    depth: number
  ): { normalAfter: ScopeFrame[]; postTerm: boolean; catchThrows: ScopeFrame[] } {
    if (handlers.length === 0 || localThrows.length === 0) {
      return { normalAfter: tryTerm ? [] : [tryFrame], postTerm: tryTerm, catchThrows: [] }
    }
    const catchBase = cloneFrame(baseFrame)
    mergeFrames(catchBase, localThrows, false)
    const normalAfter: ScopeFrame[] = tryTerm ? [] : [tryFrame]
    const catchThrows: ScopeFrame[] = []

    for (const h of handlers) {
      const catchFrame = cloneFrame(catchBase)
      const catchBlock = createScopeFrame(catchFrame, false, catchFrame.thisAllowed)
      for (const p of toNodeArray(h.parameter)) {
        const pName = getParamName(p)
        if (pName) catchBlock.bindings.set(pName, NO_ROLE)
      }
      const catchFlow: FlowState = {
        throwSnapshots: catchThrows,
        exitSnapshots: shared.exits,
        breakFrames: shared.breaks,
        continueFrames: shared.continues,
      }
      const term = h.body ? this.evalStmt(h.body, catchBlock, catchFlow, depth + 1, 0) : false
      if (!term) normalAfter.push(catchFrame)
    }
    return { normalAfter, postTerm: normalAfter.length === 0, catchThrows }
  }

  /**
   * Run `finally` once with emission enabled, then advance normal/throw/exit/break/continue channels silently.
   * @param finalizer Finally AST node
   * @param frame Destination continuation frame
   * @param caught Result from try/catch evaluation
   * @param caught.normalAfter Normal continuation frames surviving try/catch
   * @param caught.postTerm Whether normal continuation definitely terminated
   * @param abn Abnormal channel snapshots entering `finally`
   * @param abn.throws Throw snapshots
   * @param abn.exits Early-return snapshots
   * @param abn.breaks Break snapshots
   * @param abn.continues Continue snapshots
   * @param flow Outer flow collector
   * @param depth Recursion depth
   * @returns {boolean} True when normal flow after finally definitely terminates
   */
  private evalFinally(
    finalizer: Node,
    frame: ScopeFrame,
    caught: { normalAfter: ScopeFrame[]; postTerm: boolean },
    abn: { throws: ScopeFrame[]; exits: ScopeFrame[]; breaks: ScopeFrame[]; continues: ScopeFrame[] },
    flow: FlowState,
    depth: number
  ): boolean {
    const finEmitFrame = cloneFrame(frame)
    const entries = [...caught.normalAfter, ...abn.throws, ...abn.exits, ...abn.breaks, ...abn.continues]
    if (entries.length > 0) mergeFrames(finEmitFrame, entries, false)
    const finTerm = this.evalStmt(finalizer, finEmitFrame, {}, depth + 1, 0)

    const normAdv = this.advanceSilentChannel(caught.normalAfter, frame, finalizer, depth)
    const throwAdv = this.advanceSilentChannel(abn.throws, frame, finalizer, depth)
    const exitAdv = this.advanceSilentChannel(abn.exits, frame, finalizer, depth)
    const breakAdv = this.advanceSilentChannel(abn.breaks, frame, finalizer, depth)
    const contAdv = this.advanceSilentChannel(abn.continues, frame, finalizer, depth)
    if (!finTerm && normAdv.survived.length > 0) mergeFrames(frame, normAdv.survived, false)

    const allAdv = [normAdv, throwAdv, exitAdv, breakAdv, contAdv]
    this.propagateAbnormal(flow, {
      throws: [...throwAdv.survived, ...allAdv.flatMap((adv) => adv.throws)],
      exits: [...exitAdv.survived, ...allAdv.flatMap((adv) => adv.exits)],
      breaks: [...breakAdv.survived, ...allAdv.flatMap((adv) => adv.breaks)],
      continues: [...contAdv.survived, ...allAdv.flatMap((adv) => adv.continues)],
    })
    return finTerm || caught.postTerm
  }

  /**
   * Advance a single channel of frames through `finally` with emission disabled.
   * @param entryFrames Frames entering finally on this channel
   * @param template Template frame
   * @param finalizer Finally AST node
   * @param depth Recursion depth
   * @returns {{ survived: ScopeFrame[]; throws: ScopeFrame[]; exits: ScopeFrame[]; breaks: ScopeFrame[]; continues: ScopeFrame[] }} Advanced channel state
   */
  private advanceSilentChannel(
    entryFrames: ScopeFrame[],
    template: ScopeFrame,
    finalizer: Node,
    depth: number
  ): {
    survived: ScopeFrame[]
    throws: ScopeFrame[]
    exits: ScopeFrame[]
    breaks: ScopeFrame[]
    continues: ScopeFrame[]
  } {
    const survived: ScopeFrame[] = []
    const throws: ScopeFrame[] = []
    const exits: ScopeFrame[] = []
    const breaks: ScopeFrame[] = []
    const continues: ScopeFrame[] = []
    if (entryFrames.length === 0) return { survived, throws, exits, breaks, continues }
    const work = cloneFrame(template)
    mergeFrames(work, entryFrames, false)
    const prevEmit = this.ctx.emitEnabled
    this.ctx.emitEnabled = false
    let term = false
    try {
      const flow: FlowState = {
        throwSnapshots: throws,
        exitSnapshots: exits,
        breakFrames: breaks,
        continueFrames: continues,
      }
      term = this.evalStmt(finalizer, work, flow, depth + 1, 0)
    } finally {
      this.ctx.emitEnabled = prevEmit
    }
    if (!term) survived.push(work)
    return { survived, throws, exits, breaks, continues }
  }

  /**
   * Forward unhandled throws, returns, breaks, and continues to the enclosing flow context.
   * @param flow Outer flow collector
   * @param abn Abnormal channel snapshots
   * @param abn.throws Throw snapshots
   * @param abn.exits Early-return snapshots
   * @param abn.breaks Break snapshots
   * @param abn.continues Continue snapshots
   */
  private propagateAbnormal(
    flow: FlowState,
    abn: { throws: ScopeFrame[]; exits: ScopeFrame[]; breaks: ScopeFrame[]; continues: ScopeFrame[] }
  ): void {
    if (flow.throwSnapshots && abn.throws.length > 0) flow.throwSnapshots.push(...abn.throws)
    if (flow.exitSnapshots && abn.exits.length > 0) flow.exitSnapshots.push(...abn.exits)
    if (flow.breakFrames && abn.breaks.length > 0) flow.breakFrames.push(...abn.breaks)
    if (flow.continueFrames && abn.continues.length > 0) flow.continueFrames.push(...abn.continues)
  }

  /**
   * Walk an expression AST node with cycle guard and lexical binding tracking.
   * @param node Expression AST node
   * @param frame Active scope frame
   * @param depth Recursion depth
   */
  private walkExpr(node: Node, frame: ScopeFrame, depth: number): void {
    if (depth > MAX_AST_WALK_DEPTH || this.ctx.activeNodes.has(node)) return
    this.ctx.activeNodes.add(node)
    try {
      this.walkExprInner(node, frame, depth)
    } finally {
      this.ctx.activeNodes.delete(node)
    }
  }

  /**
   * Handle `req.file(...).upload(cb)` by walking the callee and seeding param 1 (`files`) inside `cb`.
   * @param node Candidate CallExpression node
   * @param frame Active scope frame
   * @param depth Recursion depth
   * @returns {boolean} True when handled as a Skipper upload call
   */
  private tryWalkSkipperUploadCall(node: Node, frame: ScopeFrame, depth: number): boolean {
    if (!isCallExpression(node)) return false
    const uploadCb = matchSkipperUploadCallback(node, frame)
    if (!uploadCb) return false
    const { callee, arguments: args } = node as { callee?: Node; arguments?: Node[] }
    if (callee) this.walkExpr(callee, frame, depth + 1)
    if (args && args[0] && args[0] !== uploadCb) this.walkExpr(args[0], frame, depth + 1)
    this.walkNestedFn(uploadCb, frame, depth, true)
    return true
  }

  /**
   * Dispatch expression traversal for a node already guarded by `activeNodes`.
   * @param node Expression AST node
   * @param frame Active scope frame
   * @param depth Recursion depth
   */
  private walkExprInner(node: Node, frame: ScopeFrame, depth: number): void {
    const nodeType = (node as { type: string }).type
    if (isIdentifier(node)) {
      recordIdentifierSpan(node, frame, this.ctx)
      return
    }
    if (isThisExpression(node)) {
      recordThisSpan(node, frame, this.ctx)
      return
    }
    if (isVariableDeclaration(node)) {
      this.walkVarDecl(node, frame, depth)
      return
    }
    if (isAssignmentExpression(node)) {
      this.walkAssign(node, frame, depth)
      return
    }
    if (nodeType === 'ConditionalExpression') {
      this.walkConditional(node, frame, depth)
      return
    }
    if (isFunctionDefinition(node)) {
      this.walkNestedFn(node, frame, depth, false)
      return
    }
    if (this.tryWalkSkipperUploadCall(node, frame, depth)) return
    if (nodeType === 'Sequence') {
      const { expressions } = node as { expressions?: Node[] }
      for (const expr of expressions || []) {
        if (isAstNode(expr)) this.walkExpr(expr, frame, depth + 1)
      }
      return
    }
    this.walkGenericChildren(node, frame, depth)
  }

  /**
   * Walk a VariableDeclaration and update the active frame.
   * @param node VariableDeclaration AST node
   * @param frame Active scope frame
   * @param depth Recursion depth
   */
  private walkVarDecl(node: VariableDeclaration, frame: ScopeFrame, depth: number): void {
    if (node.init) this.walkExpr(node.init, frame, depth + 1)
    if (isIdentifier(node.id)) {
      const initNode = node.init ?? undefined
      frame.bindings.set(node.id.name, classifyRhsBinding(initNode, frame))
      const isUpstream =
        isReqFileCallNode(initNode, frame) || (isIdentifier(initNode) && isSkipperUpstreamAlias(frame, initNode.name))
      if (isUpstream) frame.skipperUpstreams.add(node.id.name)
      else frame.skipperUpstreams.delete(node.id.name)
      if (isIdentifier(initNode) && isSkipperFilesAlias(frame, initNode.name)) frame.skipperFiles.add(node.id.name)
      else frame.skipperFiles.delete(node.id.name)
    }
  }

  /**
   * Walk an AssignmentExpression and update the owning binding inside the current function boundary.
   * @param node AssignmentExpression AST node
   * @param frame Active scope frame
   * @param depth Recursion depth
   */
  private walkAssign(node: AssignmentExpression, frame: ScopeFrame, depth: number): void {
    if (node.right) this.walkExpr(node.right, frame, depth + 1)
    if (isIdentifier(node.left)) {
      const rhsNode = node.right ?? undefined
      const target = findOwningFrameInFunction(frame, node.left.name) ?? frame
      target.bindings.set(node.left.name, classifyRhsBinding(rhsNode, frame))
      if (isReqFileCallNode(rhsNode, frame) || (isIdentifier(rhsNode) && isSkipperUpstreamAlias(frame, rhsNode.name))) {
        target.skipperUpstreams.add(node.left.name)
      } else {
        target.skipperUpstreams.delete(node.left.name)
      }
      if (isIdentifier(rhsNode) && isSkipperFilesAlias(frame, rhsNode.name)) {
        target.skipperFiles.add(node.left.name)
      } else {
        target.skipperFiles.delete(node.left.name)
      }
      return
    }
    if (node.left) this.walkExpr(node.left, frame, depth + 1)
  }

  /**
   * Walk a ConditionalExpression (`test ? consequent : alternative`) on cloned branch frames.
   * @param node ConditionalExpression AST node
   * @param frame Pre-conditional frame
   * @param depth Recursion depth
   */
  private walkConditional(node: Node, frame: ScopeFrame, depth: number): void {
    const cond = node as { test?: Node; consequent?: Node; alternative?: Node }
    if (cond.test) this.walkExpr(cond.test, frame, depth + 1)
    const consFrame = cloneFrame(frame)
    const altFrame = cloneFrame(frame)
    if (cond.consequent) this.walkExpr(cond.consequent, consFrame, depth + 1)
    if (cond.alternative) this.walkExpr(cond.alternative, altFrame, depth + 1)
    mergeFrames(frame, [consFrame, altFrame], false)
  }

  /**
   * Walk a nested FunctionDefinition. Arrow functions inherit `thisAllowed` when confirmed by
   * source span; Skipper upload callbacks seed parameter 1 (`files`) as `skipperFiles`.
   * @param fnNode Nested FunctionDefinition node
   * @param parentFrame Enclosing scope frame
   * @param depth Recursion depth
   * @param isSkipperUploadCb True when `fnNode` is the callback argument to `req.file(...).upload(cb)`
   */
  private walkNestedFn(
    fnNode: FunctionDefinition,
    parentFrame: ScopeFrame,
    depth: number,
    isSkipperUploadCb: boolean
  ): void {
    const inheritThis = parentFrame.thisAllowed && isArrowFunctionFromSource(fnNode, this.ctx.sourceText)
    const nestedFrame = createScopeFrame(parentFrame, true, inheritThis)
    const params = fnNode.parameters || []
    for (let i = 0; i < params.length; i++) {
      const pName = getParamName(params[i] as Node | undefined)
      if (!pName) continue
      nestedFrame.bindings.set(pName, NO_ROLE)
      if (isSkipperUploadCb && i === 1) nestedFrame.skipperFiles.add(pName)
    }
    if (fnNode.body) {
      const stmts = unwrapBodyStatements(fnNode.body as Node)
      seedHoistedFunctionNames(stmts, nestedFrame)
      this.evalSequence(stmts, nestedFrame, {}, depth + 1, 0)
    }
  }

  /**
   * Walk remaining child AST nodes generically while skipping metadata keys.
   * @param node Current AST node
   * @param frame Active scope frame
   * @param depth Recursion depth
   */
  private walkGenericChildren(node: Node, frame: ScopeFrame, depth: number): void {
    const record = node as unknown as Record<string, unknown>
    for (const key of Object.keys(record)) {
      if (SKIPPED_NODE_KEYS.has(key)) continue
      const val = record[key]
      if (Array.isArray(val)) {
        for (const item of val) {
          if (isAstNode(item)) this.walkExpr(item, frame, depth + 1)
        }
      } else if (isAstNode(val)) {
        this.walkExpr(val, frame, depth + 1)
      }
    }
  }
}

/**
 * Collect exact AST spans for live `req`, `inputs`, Actions2 `this`, and Skipper upstream bindings
 * using branch-sensitive, termination-aware control-flow evaluation.
 * @param fnNode Handler FunctionDefinition AST node
 * @param reqParamIndex Index of `req` parameter, or -1 when not applicable
 * @param inputsParamIndex Index of Actions2 `inputs` parameter, or -1 when not applicable
 * @param allowThisReq True for Actions2 `fn` handlers where `this.req` is bound by Sails
 * @param sourceText Optional source text enabling lexical `this` inheritance for nested arrows
 * @returns {SailsHandlerBindings} Sets of valid root span keys
 */
export function collectSailsHandlerBindings(
  fnNode: FunctionDefinition,
  reqParamIndex: number,
  inputsParamIndex: number,
  allowThisReq: boolean,
  sourceText?: string
): SailsHandlerBindings {
  const ctx: WalkContext = {
    validReqRootSpans: new Set<string>(),
    validInputsRootSpans: new Set<string>(),
    validThisSpans: new Set<string>(),
    skipperUpstreamSpans: new Set<string>(),
    skipperFilesRootSpans: new Set<string>(),
    activeNodes: new Set<Node>(),
    emitEnabled: true,
    sourceText,
  }
  if (!fnNode.body) return ctx

  const rootFrame = createScopeFrame(null, true, allowThisReq)
  const params = fnNode.parameters || []
  for (let i = 0; i < params.length; i++) {
    const pName = getParamName(params[i] as Node | undefined)
    if (!pName) continue
    if (i === reqParamIndex) rootFrame.bindings.set(pName, REQ_ROLE)
    else if (i === inputsParamIndex) rootFrame.bindings.set(pName, INPUTS_ROLE)
    else rootFrame.bindings.set(pName, NO_ROLE)
  }

  const stmts = unwrapBodyStatements(fnNode.body as Node)
  seedHoistedFunctionNames(stmts, rootFrame)
  const evaluator = new SailsFlowEvaluator(ctx)
  evaluator.evalSequence(stmts, rootFrame, {}, 0, 0)
  return {
    validReqRootSpans: ctx.validReqRootSpans,
    validInputsRootSpans: ctx.validInputsRootSpans,
    validThisSpans: ctx.validThisSpans,
    skipperUpstreamSpans: ctx.skipperUpstreamSpans,
    skipperFilesRootSpans: ctx.skipperFilesRootSpans,
  }
}
