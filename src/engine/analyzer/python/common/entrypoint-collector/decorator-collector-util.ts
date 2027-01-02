import fs from 'fs'

// eslint-disable-next-line @typescript-eslint/no-var-requires
const { findSourceOfFuncParam } = require('./python-entrypoint-source')

const MAX_AST_DEPTH = 64
const MAX_MEMBER_DEPTH = 32
const NULL_COMPOSITE_KEY = '@@NULL@@'
const UNDEFINED_COMPOSITE_KEY = '@@UNDEFINED@@'

interface CollectedFunctionEntry {
  node: any
  inClass: boolean
}

type SourceLinesCache = Map<string, string[] | null>

/**
 * Safely check an own property without relying on Object.prototype methods.
 * @param obj Target object
 * @param key Property name
 * @returns {boolean} True when key is an own property on obj
 */
function hasOwn(obj: any, key: string): boolean {
  return obj !== null && obj !== undefined && Object.prototype.hasOwnProperty.call(obj, key)
}

/**
 * Check whether an AST node is a valid Identifier with a string name.
 * @param node AST node
 * @returns {boolean} True when node is a named Identifier
 */
function isNamedIdentifier(node: any): boolean {
  return Boolean(node && typeof node === 'object' && node.type === 'Identifier' && typeof node.name === 'string')
}

/**
 * Normalize a slash-separated path by converting backslashes and collapsing repeated slashes.
 * @param rawPath Raw file path
 * @returns {string} Slash-normalized path
 */
function normalizeSlashes(rawPath: string): string {
  return rawPath.replace(/\\/g, '/').replace(/\/+/g, '/')
}

/**
 * Normalize a file path to a project-relative POSIX path starting with '/'.
 * Handles Windows/mixed separators, repeated slashes, trailing slashes,
 * drive-letter casing, already-relative paths, and directory prefix collisions.
 * @param filename Source file path
 * @param dir Project root directory
 * @returns {string | null} Normalized relative path or null when filename is empty
 */
function toRelativeFilePath(filename: string | null | undefined, dir: string | null | undefined): string | null {
  if (filename === null || filename === undefined || !filename) {
    return null
  }
  const normFile = normalizeSlashes(filename)
  if (!dir) {
    return normFile
  }
  const normDir = normalizeSlashes(dir).replace(/\/+$/, '')
  if (!normDir) {
    return normFile.startsWith('/') ? normFile : `/${normFile}`
  }
  if (normFile === normDir) {
    return '/'
  }
  if (normFile.startsWith(`${normDir}/`)) {
    return normFile.slice(normDir.length)
  }
  const lowerFile = normFile.toLowerCase()
  const lowerDir = normDir.toLowerCase()
  if (/^[a-z]:\//.test(lowerFile) && lowerFile.startsWith(`${lowerDir}/`)) {
    return normFile.slice(normDir.length)
  }
  if (!normFile.startsWith('/') && !/^[a-zA-Z]:\//.test(normFile)) {
    return `/${normFile}`
  }
  return normFile
}

/**
 * Normalize a relative file path key for cross-platform fclos index matching.
 * Preserves null, undefined, and empty string sentinels while normalizing slashes.
 * @param filePath Relative file path key
 * @returns {string} Normalized key string
 */
function normalizeCompositeFileKey(filePath: string | null | undefined): string {
  if (filePath === null) {
    return NULL_COMPOSITE_KEY
  }
  if (filePath === undefined) {
    return UNDEFINED_COMPOSITE_KEY
  }
  if (filePath === '') {
    return ''
  }
  return normalizeSlashes(filePath)
}

/**
 * Normalize a function name key while preserving null/undefined sentinels.
 * @param funcName Function name
 * @returns {string} Normalized function key string
 */
function normalizeCompositeFuncKey(funcName: string | null | undefined): string {
  if (funcName === null) {
    return NULL_COMPOSITE_KEY
  }
  if (funcName === undefined) {
    return UNDEFINED_COMPOSITE_KEY
  }
  return funcName
}

/**
 * Load source lines for a file once into the provided cache.
 * @param sourcefile File path to read
 * @param cache Per-scan line cache
 * @returns {string[] | null} File lines or null if unreadable
 */
function getSourceLines(sourcefile: string | undefined, cache?: SourceLinesCache): string[] | null {
  if (!sourcefile || !cache) {
    return null
  }
  if (cache.has(sourcefile)) {
    return cache.get(sourcefile) || null
  }
  try {
    const lines = fs.readFileSync(sourcefile, 'utf8').split(/\r?\n/)
    cache.set(sourcefile, lines)
    return lines
  } catch (e) {
    cache.set(sourcefile, null)
    return null
  }
}

/**
 * Detect whether a MemberAccess node represents a Python subscript expression.
 * Real uast4py parses @registry[tool] and @app[server].tool as MemberAccess with
 * computed=false, while populating property.loc.start (unlike dotted attribute access).
 * Uses UTF-8 byte offsets with bounds checks to handle non-ASCII source lines safely.
 * @param node MemberAccess AST node
 * @param sourceLinesCache Optional per-scan source line cache
 * @returns {boolean} True when node is a subscript or non-identifier property lookup
 */
function isRealSubscriptMemberAccess(node: any, sourceLinesCache?: SourceLinesCache): boolean {
  if (node.computed === true || !isNamedIdentifier(node.property)) {
    return true
  }
  const propStart = node.property?.loc?.start
  if (!propStart || typeof propStart.line !== 'number') {
    return false
  }
  const lines = getSourceLines(node.property?.loc?.sourcefile, sourceLinesCache)
  if (!lines) {
    return true
  }
  const lineText = lines[propStart.line - 1]
  if (typeof lineText !== 'string' || typeof propStart.column !== 'number') {
    return true
  }
  const lineBytes = Buffer.from(lineText, 'utf8')
  let idx = propStart.column - 2
  if (idx >= lineBytes.length) {
    return true
  }
  while (idx >= 0 && (lineBytes[idx] === 0x20 || lineBytes[idx] === 0x09 || lineBytes[idx] === 0x0d)) {
    idx--
  }
  if (idx < 0) {
    return true
  }
  return lineBytes[idx] !== 0x2e
}

/**
 * Iteratively unwrap CallExpression decorators to their callee target.
 * Bounded by visited set and MAX_MEMBER_DEPTH to prevent infinite loops on cyclic ASTs.
 * @param decoratorObj Decorator AST node
 * @returns {any | null} Inner non-call target node or null if cyclic/too deep
 */
function unwrapDecoratorCall(decoratorObj: any): any | null {
  const visited = new Set<any>()
  let current: any = decoratorObj
  let depth = 0
  while (current && typeof current === 'object' && current.type === 'CallExpression') {
    if (visited.has(current) || depth >= MAX_MEMBER_DEPTH) {
      return null
    }
    visited.add(current)
    if (!hasOwn(current, 'callee')) {
      return null
    }
    current = current.callee
    depth++
  }
  return current || null
}

/**
 * Extract the identifier segments from a non-computed, non-subscript MemberAccess chain.
 * @param node MemberAccess AST node
 * @param sourceLinesCache Optional per-scan source line cache
 * @returns {string[] | null} Ordered identifier segments or null if invalid/subscript/cyclic
 */
function extractMemberAccessSegments(node: any, sourceLinesCache?: SourceLinesCache): string[] | null {
  if (!node || typeof node !== 'object' || node.type !== 'MemberAccess') {
    return null
  }
  const segments: string[] = []
  const visited = new Set<any>()
  let current: any = node
  let depth = 0
  while (current && typeof current === 'object' && current.type === 'MemberAccess') {
    if (visited.has(current) || depth >= MAX_MEMBER_DEPTH) {
      return null
    }
    if (isRealSubscriptMemberAccess(current, sourceLinesCache)) {
      return null
    }
    visited.add(current)
    segments.unshift(current.property.name)
    current = current.object
    depth++
  }
  if (!isNamedIdentifier(current)) {
    return null
  }
  segments.unshift(current.name)
  return segments
}

/**
 * Extract segments for either a plain Identifier or a valid MemberAccess chain.
 * @param node AST node
 * @param sourceLinesCache Optional per-scan source line cache
 * @returns {string[] | null} Ordered identifier segments or null
 */
function extractNameSegments(node: any, sourceLinesCache?: SourceLinesCache): string[] | null {
  if (isNamedIdentifier(node)) {
    return [node.name]
  }
  if (node && typeof node === 'object' && node.type === 'MemberAccess') {
    return extractMemberAccessSegments(node, sourceLinesCache)
  }
  return null
}

/**
 * Check whether an array/object node has already been visited and mark it before recursing.
 * @param node AST node or array
 * @param visited Cycle-guard set
 * @returns {boolean} True if safe to visit, false if already visited
 */
function markVisited(node: any, visited: Set<any>): boolean {
  if (visited.has(node)) {
    return false
  }
  visited.add(node)
  return true
}

/**
 * Recursively collect FunctionDefinition entries across top-level statements,
 * classes, nested factory functions, and control-flow blocks with depth/cycle guards.
 * Arrays are registered in visited before descending into their items.
 * @param nodes Statement list or single AST node
 * @param out Collected function entries with class-membership context
 * @param visited Cycle-guard set
 * @param depth Current recursion depth
 * @param inClass True when currently directly inside a ClassDefinition body
 */
function collectFunctionEntries(
  nodes: any,
  out: CollectedFunctionEntry[],
  visited: Set<any>,
  depth: number,
  inClass: boolean
): void {
  if (!nodes || typeof nodes !== 'object' || depth > MAX_AST_DEPTH) {
    return
  }
  if (!markVisited(nodes, visited)) {
    return
  }
  if (Array.isArray(nodes)) {
    for (const item of nodes) {
      collectFunctionEntries(item, out, visited, depth + 1, inClass)
    }
    return
  }

  switch (nodes.type) {
    case 'FunctionDefinition':
      out.push({ node: nodes, inClass })
      collectFunctionEntries(nodes.body, out, visited, depth + 1, false)
      break
    case 'ClassDefinition':
      collectFunctionEntries(nodes.body, out, visited, depth + 1, true)
      break
    case 'BlockStatement':
    case 'ScopedStatement':
      collectFunctionEntries(nodes.body, out, visited, depth + 1, inClass)
      break
    case 'IfStatement':
      collectFunctionEntries(nodes.consequent, out, visited, depth + 1, inClass)
      collectFunctionEntries(nodes.alternative, out, visited, depth + 1, inClass)
      break
    case 'TryStatement':
      // Real uast4py visit_Try() emits body, handlers, and finalizer (not orelse).
      collectFunctionEntries(nodes.body, out, visited, depth + 1, inClass)
      if (Array.isArray(nodes.handlers)) {
        for (const handler of nodes.handlers) {
          collectFunctionEntries(handler?.body, out, visited, depth + 1, inClass)
        }
      }
      collectFunctionEntries(nodes.finalizer, out, visited, depth + 1, inClass)
      break
    default:
      break
  }
}

/**
 * Determine whether a decorator list contains a given builtin method decorator name.
 * @param decorators Decorator AST array
 * @param targetName Builtin decorator name ('classmethod' or 'staticmethod')
 * @param sourceLinesCache Optional per-scan source line cache
 * @returns {boolean} True when decorator is present
 */
function hasMethodKindDecorator(
  decorators: any[],
  targetName: 'classmethod' | 'staticmethod',
  sourceLinesCache?: SourceLinesCache
): boolean {
  for (const deco of decorators) {
    const target = unwrapDecoratorCall(deco)
    const segments = extractNameSegments(target, sourceLinesCache)
    if (!segments) {
      continue
    }
    const dotted = segments.join('.')
    if (dotted === targetName || dotted === `builtins.${targetName}`) {
      return true
    }
  }
  return false
}

/**
 * Collect parameter taint sources while excluding bound method receivers (self/cls).
 * Handles plain functions, instance methods (with or without parser-stripped self),
 * @classmethod (excluding cls), and @staticmethod (keeping all parameters, including self).
 * @param filename Source file path
 * @param funcName Function name
 * @param funcNode FunctionDefinition AST node
 * @param inClass True when function is directly defined in a ClassDefinition
 * @param sourceLinesCache Optional per-scan source line cache
 * @returns {any[]} Parameter taint sources
 */
function collectDecoratorParamSources(
  filename: string,
  funcName: string,
  funcNode: any,
  inClass: boolean,
  sourceLinesCache?: SourceLinesCache
): any[] {
  const params = Array.isArray(funcNode?.parameters) ? funcNode.parameters : []
  if (params.length === 0) {
    return []
  }
  const decorators = Array.isArray(funcNode?._meta?.decorators) ? funcNode._meta.decorators : []
  const isStatic = hasMethodKindDecorator(decorators, 'staticmethod', sourceLinesCache)
  const isClassMethod = !isStatic && inClass && hasMethodKindDecorator(decorators, 'classmethod', sourceLinesCache)
  const firstParamName = params[0]?.id?.name
  const skipFirst = isClassMethod || (!isStatic && inClass && firstParamName === 'self')

  const indices: number[] = []
  for (let i = skipFirst ? 1 : 0; i < params.length; i++) {
    indices.push(i)
  }
  if (indices.length === 0) {
    return []
  }
  return findSourceOfFuncParam(filename, funcName, funcNode, indices) || []
}

export type { CollectedFunctionEntry, SourceLinesCache }

export {
  MAX_AST_DEPTH,
  MAX_MEMBER_DEPTH,
  NULL_COMPOSITE_KEY,
  UNDEFINED_COMPOSITE_KEY,
  hasOwn,
  isNamedIdentifier,
  getSourceLines,
  toRelativeFilePath,
  normalizeCompositeFileKey,
  normalizeCompositeFuncKey,
  isRealSubscriptMemberAccess,
  unwrapDecoratorCall,
  extractMemberAccessSegments,
  extractNameSegments,
  collectFunctionEntries,
  collectDecoratorParamSources,
}
