import * as fs from 'fs'
import * as path from 'path'

export type OpenApiSpecVersion = '2' | '3' | 'unknown'

export interface OpenApiOperation {
  httpMethod: string
  path: string
  operationId?: string
  controller?: string
  paramNames: string[]
  bodyParamName?: string
  hasRequestBody: boolean
  specVersion: OpenApiSpecVersion
}

const HTTP_METHODS = new Set<string>(['get', 'put', 'post', 'delete', 'options', 'head', 'patch', 'trace'])
const INJECTED_PARAM_LOCATIONS = new Set<string>(['path', 'query', 'formData'])
const MAX_SPEC_FILE_BYTES = 2 * 1024 * 1024
const MAX_PARSE_DEPTH = 40
const MAX_REF_DEPTH = 16
const MAX_YAML_LINES = 50000
const FORBIDDEN_KEYS = new Set<string>(['__proto__', 'constructor', 'prototype'])
const LITERAL_BLOCK_HEADERS = new Set<string>(['|', '|-', '|+'])
const FOLDED_BLOCK_HEADERS = new Set<string>(['>', '>-', '>+'])

const YAML_LITERALS: Record<string, unknown> = {
  '': null,
  null: null,
  '~': null,
  true: true,
  True: true,
  TRUE: true,
  false: false,
  False: false,
  FALSE: false,
}

interface RawYamlLine {
  indent: number
  raw: string
  trimmed: string
}

interface YamlLine {
  indent: number
  text: string
  rawIndex: number
}

interface ParseContext {
  lines: YamlLine[]
  rawLines: RawYamlLine[]
  index: number
  anchors: Map<string, unknown>
}

interface QuoteScanState {
  inSingle: boolean
  inDouble: boolean
  escaped: boolean
}

type BlockParserFn = (ctx: ParseContext, expectedIndent: number, depth: number) => unknown

/**
 * Creates a null-prototype dictionary to prevent prototype pollution or inherited property lookup.
 * @returns {Record<string, unknown>} Fresh null-prototype mapping object
 */
function createSafeMap(): Record<string, unknown> {
  return Object.create(null) as Record<string, unknown>
}

/**
 * Sets a key-value pair on a mapping object while rejecting dangerous prototype keys.
 * @param target Mapping object
 * @param key Property key
 * @param value Property value
 * @returns {void}
 */
function setSafeKey(target: Record<string, unknown>, key: string, value: unknown): void {
  if (FORBIDDEN_KEYS.has(key)) return
  target[key] = value
}

/**
 * Checks whether an object is a plain record (including null-prototype maps) rather than an array.
 * @param value Candidate value
 * @returns {boolean} True when value is a non-null non-array object
 */
function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value && typeof value === 'object' && !Array.isArray(value))
}

/**
 * Advances quote/escape tracking state for one character in a YAML line.
 * @param state Mutable scan state
 * @param ch Current character
 * @returns {boolean} True when the character is inside quotes or consumed by escaping
 */
function advanceQuoteState(state: QuoteScanState, ch: string): boolean {
  if (state.inDouble && state.escaped) {
    state.escaped = false
    return true
  }
  if (state.inDouble && ch === '\\') {
    state.escaped = true
    return true
  }
  if (ch === "'" && !state.inDouble) {
    state.inSingle = !state.inSingle
    return true
  }
  if (ch === '"' && !state.inSingle) {
    state.inDouble = !state.inDouble
    return true
  }
  return state.inSingle || state.inDouble
}

/**
 * Strips an unquoted inline YAML comment starting with whitespace + `#`.
 * Preserves `#` characters inside single or double quoted strings.
 * @param line Raw trimmed YAML line text
 * @returns {string} Line text without trailing inline comment
 */
function stripInlineComment(line: string): string {
  const state: QuoteScanState = { inSingle: false, inDouble: false, escaped: false }
  for (let i = 0; i < line.length; i++) {
    if (advanceQuoteState(state, line[i])) continue
    if (line[i] === '#' && (i === 0 || line[i - 1] === ' ' || line[i - 1] === '\t')) {
      return line.slice(0, i).trimEnd()
    }
  }
  return line.trimEnd()
}

/**
 * Tokenizes raw YAML text into non-empty lines plus raw lines for verbatim block scalar consumption.
 * Returns null when the document exceeds the configured line budget (never silently truncates).
 * @param raw Raw YAML file content
 * @returns {{ lines: YamlLine[]; rawLines: RawYamlLine[] } | null} Tokenized lines or null if over budget
 */
function tokenizeYamlLines(raw: string): { lines: YamlLine[]; rawLines: RawYamlLine[] } | null {
  const split = raw.split(/\r?\n/)
  if (split.length > MAX_YAML_LINES) return null
  const rawLines: RawYamlLine[] = []
  const lines: YamlLine[] = []
  for (let i = 0; i < split.length; i++) {
    const expanded = split[i].replace(/\t/g, '  ')
    const trimmed = expanded.trimStart()
    const indent = expanded.length - trimmed.length
    rawLines.push({ indent, raw: expanded, trimmed })
    if (trimmed.length === 0 || trimmed.startsWith('#')) continue
    if (trimmed === '---') continue
    if (trimmed === '...') break
    const cleaned = stripInlineComment(trimmed)
    if (cleaned.length > 0) lines.push({ indent, text: cleaned, rawIndex: i })
  }
  return { lines, rawLines }
}

/**
 * Unescapes a double-quoted YAML scalar string.
 * @param inner Content between outer double quotes
 * @returns {string} Unescaped string value
 */
function unescapeDoubleQuoted(inner: string): string {
  return inner.replace(/\\(["\\/bfnrt])/g, (_m, ch: string) => {
    const map: Record<string, string> = {
      '"': '"',
      '\\': '\\',
      '/': '/',
      b: '\b',
      f: '\f',
      n: '\n',
      r: '\r',
      t: '\t',
    }
    return map[ch] ?? ch
  })
}

/**
 * Parses a YAML scalar token into a JavaScript primitive.
 * @param token Trimmed scalar token text
 * @returns {unknown} Parsed primitive value
 */
function parseYamlScalar(token: string): unknown {
  const trimmed = token.trim()
  if (Object.prototype.hasOwnProperty.call(YAML_LITERALS, trimmed)) return YAML_LITERALS[trimmed]
  if (trimmed.length >= 2 && trimmed.startsWith("'") && trimmed.endsWith("'")) {
    return trimmed.slice(1, -1).replace(/''/g, "'")
  }
  if (trimmed.length >= 2 && trimmed.startsWith('"') && trimmed.endsWith('"')) {
    return unescapeDoubleQuoted(trimmed.slice(1, -1))
  }
  if (/^-?\d+(\.\d+)?$/.test(trimmed)) return Number(trimmed)
  return trimmed
}

/**
 * Updates flow bracket/brace nesting depth for one unquoted YAML character.
 * @param ch Current character
 * @param depth Current nesting depth
 * @returns {number} Updated nesting depth
 */
function updateFlowDepth(ch: string, depth: number): number {
  if (ch === '[' || ch === '{') return depth + 1
  if (ch === ']' || ch === '}') return Math.max(0, depth - 1)
  return depth
}

/**
 * Splits a flow-style YAML sequence or mapping body on top-level commas.
 * @param body Inner text inside `[...]` or `{...}`
 * @returns {string[]} Top-level comma-separated segments
 */
function splitFlowItems(body: string): string[] {
  const items: string[] = []
  const state: QuoteScanState = { inSingle: false, inDouble: false, escaped: false }
  let depth = 0
  let start = 0
  for (let i = 0; i < body.length; i++) {
    const ch = body[i]
    if (advanceQuoteState(state, ch)) continue
    depth = updateFlowDepth(ch, depth)
    if (ch === ',' && depth === 0) {
      const piece = body.slice(start, i).trim()
      if (piece.length > 0) items.push(piece)
      start = i + 1
    }
  }
  const tail = body.slice(start).trim()
  if (tail.length > 0) items.push(tail)
  return items
}

/**
 * Finds the index of the unquoted mapping separator `:` in a YAML line.
 * @param text Candidate YAML mapping line
 * @returns {number} Index of separator colon or -1 when absent
 */
function findMappingColon(text: string): number {
  const state: QuoteScanState = { inSingle: false, inDouble: false, escaped: false }
  let flowDepth = 0
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]
    if (advanceQuoteState(state, ch)) continue
    flowDepth = updateFlowDepth(ch, flowDepth)
    if (ch === ':' && flowDepth === 0) {
      const next = text[i + 1]
      if (next === undefined || next === ' ' || next === '\t') return i
    }
  }
  return -1
}

/**
 * Extracts an optional YAML anchor prefix (`&name`) from a value token.
 * @param text Raw value token
 * @returns {{ anchor: string | null; rest: string }} Extracted anchor name and remaining token
 */
function extractAnchor(text: string): { anchor: string | null; rest: string } {
  const match = text.match(/^&([A-Za-z0-9_-]+)(?:\s+(.*))?$/)
  if (!match) return { anchor: null, rest: text }
  return { anchor: match[1], rest: (match[2] ?? '').trim() }
}

/**
 * Parses a YAML flow sequence (`[...]`) or flow mapping (`{...}`).
 * @param text Flow expression text
 * @param anchors Active YAML anchor table
 * @param depth Current recursion depth
 * @param parseValue Recursive inline value parser callback
 * @returns {unknown} Parsed array or null-prototype object
 */
function parseFlowValue(
  text: string,
  anchors: Map<string, unknown>,
  depth: number,
  parseValue: (t: string, a: Map<string, unknown>, d: number) => unknown
): unknown {
  if (depth > MAX_PARSE_DEPTH) return null
  const trimmed = text.trim()
  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    const inner = trimmed.slice(1, -1).trim()
    return inner ? splitFlowItems(inner).map((item) => parseValue(item, anchors, depth + 1)) : []
  }
  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    const out = createSafeMap()
    const inner = trimmed.slice(1, -1).trim()
    if (!inner) return out
    for (const item of splitFlowItems(inner)) {
      const colonIdx = findMappingColon(item)
      if (colonIdx <= 0) continue
      const key = String(parseYamlScalar(item.slice(0, colonIdx)))
      setSafeKey(out, key, parseValue(item.slice(colonIdx + 1), anchors, depth + 1))
    }
    return out
  }
  return parseYamlScalar(trimmed)
}

/**
 * Parses an inline YAML value including anchors, aliases, flow collections, and scalars.
 * @param text Raw inline value text
 * @param anchors Active YAML anchor table
 * @param depth Current recursion depth
 * @returns {unknown} Parsed JS value
 */
function parseInlineValue(text: string, anchors: Map<string, unknown>, depth: number): unknown {
  const { anchor, rest } = extractAnchor(text.trim())
  if (rest.startsWith('*')) {
    const aliasName = rest.slice(1).trim()
    const resolved = anchors.get(aliasName) ?? null
    if (anchor) anchors.set(anchor, resolved)
    return resolved
  }
  const value =
    rest.startsWith('[') || rest.startsWith('{')
      ? parseFlowValue(rest, anchors, depth, parseInlineValue)
      : parseYamlScalar(rest)
  if (anchor) anchors.set(anchor, value)
  return value
}

/**
 * Checks whether a YAML line starts a block sequence item (`- ` or bare `-`).
 * @param text Trimmed YAML line text
 * @returns {boolean} True when line starts a sequence item
 */
function isSequenceLine(text: string): boolean {
  return text === '-' || text.startsWith('- ')
}

/**
 * Consumes a YAML block scalar (`|` or `>`) directly from raw lines so blank lines and `#` comments are preserved.
 * @param ctx YAML parse context
 * @param headerRawIndex Raw line index of the mapping/sequence header line
 * @param parentIndent Indentation of the owning key or sequence item
 * @param folded True for folded `>` scalars, false for literal `|` scalars
 * @returns {string} Joined block scalar string
 */
function consumeBlockScalar(ctx: ParseContext, headerRawIndex: number, parentIndent: number, folded: boolean): string {
  const chunks: string[] = []
  let contentIndent = -1
  let rawIdx = headerRawIndex + 1
  while (rawIdx < ctx.rawLines.length) {
    const rawLine = ctx.rawLines[rawIdx]
    const isBlank = rawLine.trimmed.length === 0
    if (!isBlank && rawLine.indent <= parentIndent) break
    if (!isBlank && contentIndent < 0) contentIndent = rawLine.indent
    chunks.push(isBlank ? '' : rawLine.raw.slice(contentIndent))
    rawIdx++
  }
  while (ctx.index < ctx.lines.length && ctx.lines[ctx.index].rawIndex < rawIdx) {
    ctx.index++
  }
  return folded ? chunks.join(' ').trimEnd() : chunks.join('\n')
}

/**
 * Resolves the value portion of a YAML mapping entry, including indentless block sequences.
 * @param ctx YAML parse context
 * @param line Current YAML line
 * @param rawRest Raw text after the mapping colon
 * @param rest Value text with optional anchor removed
 * @param depth Current recursion depth
 * @param parseBlock Recursive block node parser
 * @returns {unknown} Parsed mapping value
 */
function resolveMappingValue(
  ctx: ParseContext,
  line: YamlLine,
  rawRest: string,
  rest: string,
  depth: number,
  parseBlock: BlockParserFn
): unknown {
  if (LITERAL_BLOCK_HEADERS.has(rest)) return consumeBlockScalar(ctx, line.rawIndex, line.indent, false)
  if (FOLDED_BLOCK_HEADERS.has(rest)) return consumeBlockScalar(ctx, line.rawIndex, line.indent, true)
  if (rest === '') {
    const next = ctx.lines[ctx.index]
    if (!next) return null
    const isIndentlessSeq = next.indent === line.indent && isSequenceLine(next.text)
    if (next.indent > line.indent || isIndentlessSeq) {
      return parseBlock(ctx, next.indent, depth + 1)
    }
    return null
  }
  return parseInlineValue(rawRest, ctx.anchors, depth + 1)
}

/**
 * Applies a YAML merge key (`<<: *alias` or `<<: [*a, *b]`) into a target mapping without overwriting explicit keys.
 * @param target Destination mapping object
 * @param mergeValue Resolved alias object or array of alias objects
 * @param explicitKeys Set of keys explicitly declared in the mapping
 * @returns {void}
 */
function applyMergeValue(target: Record<string, unknown>, mergeValue: unknown, explicitKeys: Set<string>): void {
  const sources = Array.isArray(mergeValue) ? mergeValue : [mergeValue]
  for (const src of sources) {
    if (!isRecord(src)) continue
    for (const [k, v] of Object.entries(src)) {
      if (!explicitKeys.has(k) && !Object.prototype.hasOwnProperty.call(target, k)) {
        setSafeKey(target, k, v)
      }
    }
  }
}

/**
 * Parses a YAML mapping key-value line and records either an explicit entry or a deferred merge entry.
 * @param ctx YAML parse context
 * @param line Current YAML line
 * @param out Target mapping object mutated in place
 * @param explicitKeys Tracks explicitly defined keys so merges never overwrite them
 * @param pendingMerges Deferred merge values applied after explicit keys
 * @param depth Current recursion depth
 * @param parseBlock Recursive block node parser
 * @returns {void}
 */
function parseMappingEntry(
  ctx: ParseContext,
  line: YamlLine,
  out: Record<string, unknown>,
  explicitKeys: Set<string>,
  pendingMerges: unknown[],
  depth: number,
  parseBlock: BlockParserFn
): void {
  const colonIdx = findMappingColon(line.text)
  if (colonIdx <= 0) return
  const key = String(parseYamlScalar(line.text.slice(0, colonIdx)))
  const rawRest = line.text.slice(colonIdx + 1).trim()
  const { anchor, rest } = extractAnchor(rawRest)
  const value = resolveMappingValue(ctx, line, rawRest, rest, depth, parseBlock)
  if (anchor) ctx.anchors.set(anchor, value)
  if (key === '<<') {
    pendingMerges.push(value)
    return
  }
  explicitKeys.add(key)
  setSafeKey(out, key, value)
}

/**
 * Parses a single YAML block sequence item starting at the current context line.
 * @param ctx YAML parse context
 * @param seqIndent Expected sequence indentation
 * @param depth Current recursion depth
 * @param parseBlock Recursive block node parser
 * @returns {unknown} Parsed sequence item value
 */
function parseSequenceItem(ctx: ParseContext, seqIndent: number, depth: number, parseBlock: BlockParserFn): unknown {
  const line = ctx.lines[ctx.index]
  ctx.index++
  const afterDash = line.text.slice(1).trim()
  if (afterDash === '') {
    const next = ctx.lines[ctx.index]
    return next && next.indent > seqIndent ? parseBlock(ctx, next.indent, depth + 1) : null
  }
  const inlineColon = findMappingColon(afterDash)
  if (inlineColon > 0) {
    const itemObj = createSafeMap()
    const explicitKeys = new Set<string>()
    const pendingMerges: unknown[] = []
    const virtualIndent = seqIndent + 2
    const firstLine: YamlLine = { indent: virtualIndent, text: afterDash, rawIndex: line.rawIndex }
    parseMappingEntry(ctx, firstLine, itemObj, explicitKeys, pendingMerges, depth + 1, parseBlock)
    while (ctx.index < ctx.lines.length) {
      const next = ctx.lines[ctx.index]
      if (next.indent < virtualIndent || isSequenceLine(next.text)) break
      ctx.index++
      parseMappingEntry(ctx, next, itemObj, explicitKeys, pendingMerges, depth + 1, parseBlock)
    }
    for (const m of pendingMerges) applyMergeValue(itemObj, m, explicitKeys)
    return itemObj
  }
  return parseInlineValue(afterDash, ctx.anchors, depth + 1)
}

/**
 * Parses a YAML block node (mapping or sequence) at the given minimum indentation.
 * @param ctx YAML parse context
 * @param expectedIndent Indentation of the current block level
 * @param depth Current recursion depth
 * @returns {unknown} Parsed JS object, array, or null
 */
function parseBlockNode(ctx: ParseContext, expectedIndent: number, depth: number): unknown {
  if (depth > MAX_PARSE_DEPTH || ctx.index >= ctx.lines.length) return null
  const first = ctx.lines[ctx.index]
  if (isSequenceLine(first.text)) {
    const arr: unknown[] = []
    while (ctx.index < ctx.lines.length) {
      const cur = ctx.lines[ctx.index]
      if (cur.indent < expectedIndent || !isSequenceLine(cur.text)) break
      arr.push(parseSequenceItem(ctx, cur.indent, depth + 1, parseBlockNode))
    }
    return arr
  }
  const obj = createSafeMap()
  const explicitKeys = new Set<string>()
  const pendingMerges: unknown[] = []
  while (ctx.index < ctx.lines.length) {
    const cur = ctx.lines[ctx.index]
    if (cur.indent < expectedIndent || isSequenceLine(cur.text)) break
    ctx.index++
    parseMappingEntry(ctx, cur, obj, explicitKeys, pendingMerges, depth + 1, parseBlockNode)
  }
  for (const m of pendingMerges) applyMergeValue(obj, m, explicitKeys)
  return obj
}

/**
 * Parses a YAML OpenAPI/Swagger specification document without external dependencies.
 * Rejects over-budget documents instead of silently truncating.
 * @param raw Raw YAML text
 * @returns {Record<string, unknown> | null} Parsed root object or null when invalid or over budget
 */
export function parseYamlSubset(raw: string): Record<string, unknown> | null {
  if (Buffer.byteLength(raw, 'utf8') > MAX_SPEC_FILE_BYTES) return null
  const tokenized = tokenizeYamlLines(raw)
  if (!tokenized || tokenized.lines.length === 0) return null
  const ctx: ParseContext = {
    lines: tokenized.lines,
    rawLines: tokenized.rawLines,
    index: 0,
    anchors: new Map(),
  }
  const root = parseBlockNode(ctx, tokenized.lines[0].indent, 0)
  return isRecord(root) ? root : null
}

/**
 * Resolves a local JSON Pointer `$ref` against the root document with cycle and depth guards.
 * Uses per-branch visited sets so sibling `$ref`s sharing a definition both resolve cleanly.
 * @param root Root OpenAPI document object
 * @param candidate Candidate object that may contain `$ref`
 * @param depth Current resolution depth
 * @param visited Ancestor `$ref` pointers on this resolution chain
 * @returns {Record<string, unknown> | null} Resolved object or null when missing or cyclic
 */
function resolveLocalRef(
  root: Record<string, unknown>,
  candidate: unknown,
  depth: number = 0,
  visited: Set<string> = new Set()
): Record<string, unknown> | null {
  if (!isRecord(candidate)) return null
  const ref = candidate.$ref
  if (typeof ref !== 'string') return candidate
  if (depth > MAX_REF_DEPTH || !ref.startsWith('#/') || visited.has(ref)) return null
  const nextVisited = new Set(visited)
  nextVisited.add(ref)
  const segments = ref
    .slice(2)
    .split('/')
    .map((s) => s.replace(/~1/g, '/').replace(/~0/g, '~'))
  let cur: unknown = root
  for (const seg of segments) {
    if (!isRecord(cur) || !Object.prototype.hasOwnProperty.call(cur, seg)) return null
    cur = cur[seg]
  }
  return resolveLocalRef(root, cur, depth + 1, nextVisited)
}

const PYTHON_KEYWORDS = new Set<string>([
  'False',
  'None',
  'True',
  'and',
  'as',
  'assert',
  'async',
  'await',
  'break',
  'class',
  'continue',
  'def',
  'del',
  'elif',
  'else',
  'except',
  'finally',
  'for',
  'from',
  'global',
  'if',
  'import',
  'in',
  'is',
  'lambda',
  'nonlocal',
  'not',
  'or',
  'pass',
  'raise',
  'return',
  'try',
  'while',
  'with',
  'yield',
])

const PYTHON_COMMON_BUILTINS = new Set<string>([
  'abs',
  'aiter',
  'all',
  'anext',
  'any',
  'ascii',
  'bin',
  'bool',
  'breakpoint',
  'bytearray',
  'bytes',
  'callable',
  'chr',
  'classmethod',
  'compile',
  'complex',
  'delattr',
  'dict',
  'dir',
  'divmod',
  'enumerate',
  'eval',
  'exec',
  'filter',
  'float',
  'format',
  'frozenset',
  'getattr',
  'globals',
  'hasattr',
  'hash',
  'help',
  'hex',
  'id',
  'input',
  'int',
  'isinstance',
  'issubclass',
  'iter',
  'len',
  'list',
  'locals',
  'map',
  'max',
  'memoryview',
  'min',
  'next',
  'object',
  'oct',
  'open',
  'ord',
  'pow',
  'print',
  'property',
  'range',
  'repr',
  'reversed',
  'round',
  'set',
  'setattr',
  'slice',
  'sorted',
  'staticmethod',
  'str',
  'sum',
  'super',
  'tuple',
  'type',
  'vars',
  'zip',
])

/**
 * Applies Connexion's exact `sanitized()` parameter name transformation:
 * replaces opening `[` (unless immediately `]`) with `_`, strips non-identifier chars, and trims leading digits.
 * @param name Raw OpenAPI parameter name
 * @returns {string} Sanitized Python parameter name
 */
export function sanitizeOpenApiParamName(name: string): string {
  return name
    .trim()
    .replace(/\[(?!])/g, '_')
    .replace(/[^0-9a-zA-Z_]/g, '')
    .replace(/^[^a-zA-Z_]+/, '')
}

/**
 * Applies Connexion's `snake_and_shadow()` + `sanitized()` transformation in upstream order:
 * inflection-style `underscore()`, keyword/builtin trailing `_` shadowing, then `sanitized()`.
 * @param name Raw OpenAPI parameter name
 * @returns {string} Pythonic snake_case parameter name
 */
export function toPythonicParamName(name: string): string {
  const underscored = name
    .trim()
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1_$2')
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/-/g, '_')
    .toLowerCase()
  const shadowed =
    PYTHON_KEYWORDS.has(underscored) || PYTHON_COMMON_BUILTINS.has(underscored) ? `${underscored}_` : underscored
  return sanitizeOpenApiParamName(shadowed)
}

/**
 * Resolves the effective Python parameter name(s) for a raw OpenAPI parameter given `pythonic_params`.
 * @param rawName Raw OpenAPI parameter name
 * @param pythonicParams True when `pythonic_params=True` is enabled on app or `add_api()`
 * @returns {string[]} Matching Python handler parameter name(s)
 */
export function resolveHandlerParamNames(rawName: string, pythonicParams: boolean): string[] {
  const trimmed = rawName.trim()
  if (!trimmed) return []
  if (pythonicParams) return [toPythonicParamName(trimmed)]
  return [sanitizeOpenApiParamName(trimmed)]
}

/**
 * Extracts template path parameter names from an OpenAPI path pattern (e.g. `/users/{userId}`).
 * @param routePath OpenAPI path string
 * @returns {string[]} Extracted path parameter names
 */
function extractOpenApiPathTemplateParams(routePath: string): string[] {
  const names: string[] = []
  const regex = /\{([a-zA-Z_][a-zA-Z0-9_.-]*)\}/g
  let match = regex.exec(routePath)
  while (match !== null) {
    if (match[1]) names.push(match[1])
    match = regex.exec(routePath)
  }
  return names
}

/**
 * Collects injected OpenAPI parameters (`path`, `query`, `formData`, Swagger 2 `body`).
 * Explicitly excludes `header` and `cookie` parameters because Connexion does not inject them as kwargs.
 * @param root Root OpenAPI document for local `$ref` lookup
 * @param params Candidate parameters array
 * @param paramSet Output set of raw OpenAPI parameter names
 * @param specVersion Detected OpenAPI spec version
 * @returns {string | undefined} Declared Swagger 2 body parameter name when present
 */
function collectParametersInto(
  root: Record<string, unknown>,
  params: unknown,
  paramSet: Set<string>,
  specVersion: OpenApiSpecVersion
): string | undefined {
  if (!Array.isArray(params)) return undefined
  let bodyParamName: string | undefined
  for (const rawParam of params) {
    const param = resolveLocalRef(root, rawParam)
    if (!param || typeof param.name !== 'string' || typeof param.in !== 'string') continue
    if (INJECTED_PARAM_LOCATIONS.has(param.in)) {
      paramSet.add(param.name.trim())
    } else if (param.in === 'body' && specVersion !== '3') {
      const name = param.name.trim()
      if (name) {
        bodyParamName = name
        paramSet.add(name)
      }
    }
  }
  return bodyParamName
}

/**
 * Detects whether a parsed spec object is Swagger 2.0 or OpenAPI 3.x.
 * @param doc Parsed OpenAPI document root
 * @returns {OpenApiSpecVersion} Detected spec version
 */
function detectSpecVersion(doc: Record<string, unknown>): OpenApiSpecVersion {
  if (typeof doc.swagger === 'string' && doc.swagger.startsWith('2')) return '2'
  if (typeof doc.openapi === 'string' && doc.openapi.startsWith('3')) return '3'
  return 'unknown'
}

/**
 * Reads the operation-level router controller extension matching the OpenAPI spec version.
 * Swagger 2.0 uses `x-swagger-router-controller`; OpenAPI 3.x uses `x-openapi-router-controller`.
 * @param opObj Operation object
 * @param specVersion Detected OpenAPI spec version
 * @returns {string | undefined} Controller module string when present
 */
function getOperationController(opObj: Record<string, unknown>, specVersion: OpenApiSpecVersion): string | undefined {
  let candidate: unknown
  if (specVersion === '2') candidate = opObj['x-swagger-router-controller']
  else if (specVersion === '3') candidate = opObj['x-openapi-router-controller']
  else candidate = opObj['x-openapi-router-controller'] ?? opObj['x-swagger-router-controller']
  return typeof candidate === 'string' && candidate.trim().length > 0 ? candidate.trim() : undefined
}

/**
 * Builds an OpenApiOperation for one HTTP verb entry on a path item object.
 * @param root Root OpenAPI document
 * @param routePath OpenAPI path string
 * @param method Lowercase HTTP verb
 * @param pathParams Path-level parameters array
 * @param opValue Raw operation object
 * @param specVersion Detected OpenAPI spec version
 * @returns {OpenApiOperation | null} Parsed operation or null when invalid
 */
function buildSingleOperation(
  root: Record<string, unknown>,
  routePath: string,
  method: string,
  pathParams: unknown,
  opValue: unknown,
  specVersion: OpenApiSpecVersion
): OpenApiOperation | null {
  const opObj = resolveLocalRef(root, opValue)
  if (!opObj) return null
  const paramSet = new Set<string>(extractOpenApiPathTemplateParams(routePath))
  const pathBodyName = collectParametersInto(root, pathParams, paramSet, specVersion)
  const opBodyName = collectParametersInto(root, opObj.parameters, paramSet, specVersion)
  let bodyParamName = opBodyName ?? pathBodyName
  const reqBody = specVersion !== '2' && opObj.requestBody ? resolveLocalRef(root, opObj.requestBody) : null
  if (reqBody) {
    const customName = reqBody['x-body-name']
    bodyParamName = typeof customName === 'string' && customName.trim().length > 0 ? customName.trim() : 'body'
    paramSet.add(bodyParamName)
  }
  const rawOpId = opObj.operationId
  const operationId = typeof rawOpId === 'string' && rawOpId.trim().length > 0 ? rawOpId.trim() : undefined
  return {
    httpMethod: method,
    path: routePath,
    operationId,
    controller: getOperationController(opObj, specVersion),
    paramNames: Array.from(paramSet),
    bodyParamName,
    hasRequestBody: Boolean(bodyParamName),
    specVersion,
  }
}

/**
 * Extracts OpenApiOperation records from a single path item mapping.
 * @param root Root OpenAPI document
 * @param routePath OpenAPI path key (e.g. `/pets/{petId}`)
 * @param pathItemObj Raw path item object
 * @param specVersion Detected OpenAPI spec version
 * @returns {OpenApiOperation[]} Extracted operations for this path
 */
function extractPathOperations(
  root: Record<string, unknown>,
  routePath: string,
  pathItemObj: Record<string, unknown>,
  specVersion: OpenApiSpecVersion
): OpenApiOperation[] {
  const ops: OpenApiOperation[] = []
  const pathParams = pathItemObj.parameters
  for (const [key, value] of Object.entries(pathItemObj)) {
    const method = key.toLowerCase()
    if (!HTTP_METHODS.has(method)) continue
    const op = buildSingleOperation(root, routePath, method, pathParams, value, specVersion)
    if (op) ops.push(op)
  }
  return ops
}

/**
 * Extracts all HTTP operations from a parsed OpenAPI 2.0 (Swagger) or 3.x object.
 * @param doc Parsed OpenAPI document object
 * @returns {OpenApiOperation[]} Flat list of discovered operations
 */
export function extractOpenApiOperations(doc: Record<string, unknown>): OpenApiOperation[] {
  const { paths } = doc
  if (!isRecord(paths)) return []
  const specVersion = detectSpecVersion(doc)
  const operations: OpenApiOperation[] = []
  for (const [routePath, rawPathItem] of Object.entries(paths)) {
    if (!routePath.startsWith('/')) continue
    const pathItem = resolveLocalRef(doc, rawPathItem)
    if (!pathItem) continue
    operations.push(...extractPathOperations(doc, routePath, pathItem, specVersion))
  }
  return operations
}

/**
 * Parses an OpenAPI specification file content (JSON or YAML) and extracts operations.
 * @param content Raw file content
 * @param filePath File path used to detect JSON vs YAML format
 * @returns {OpenApiOperation[]} Extracted operations, or empty array on parse failure
 */
export function parseOpenApiSpecContent(content: string, filePath: string): OpenApiOperation[] {
  if (Buffer.byteLength(content, 'utf8') > MAX_SPEC_FILE_BYTES) return []
  const lower = filePath.toLowerCase()
  let doc: Record<string, unknown> | null = null
  if (lower.endsWith('.json') || content.trimStart().startsWith('{')) {
    try {
      const parsed = JSON.parse(content) as unknown
      doc = isRecord(parsed) ? parsed : null
    } catch {
      doc = null
    }
  } else {
    doc = parseYamlSubset(content)
  }
  return doc ? extractOpenApiOperations(doc) : []
}

/**
 * Checks whether a physical realpath stays strictly inside the resolved project root directory.
 * @param realCandidate Canonicalized file path via `fs.realpathSync`
 * @param realRoot Canonicalized project root directory via `fs.realpathSync`
 * @returns {boolean} True when candidate resides inside root
 */
function isRealPathInsideDir(realCandidate: string, realRoot: string): boolean {
  const rel = path.relative(realRoot, realCandidate)
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel)
}

/**
 * Safely reads and parses an OpenAPI spec file relative to ordered search directories.
 * Enforces `fs.realpathSync` containment (blocking symlinks/junctions) and a 2 MB file size limit.
 * @param specRef Spec filename or relative path from `add_api()`
 * @param searchDirs Ordered base directories to search
 * @param rootDir Project root directory enforcing physical path containment
 * @returns {OpenApiOperation[] | null} Parsed operations or null when missing, outside root, or invalid
 */
export function loadOpenApiSpecFile(specRef: string, searchDirs: string[], rootDir: string): OpenApiOperation[] | null {
  if (!specRef || specRef.includes('\0')) return null
  let realRoot: string
  try {
    realRoot = fs.realpathSync(path.resolve(rootDir))
  } catch {
    return null
  }
  for (const dir of searchDirs) {
    if (!dir) continue
    const candidate = path.resolve(dir, specRef)
    if (!fs.existsSync(candidate)) continue
    try {
      const realCandidate = fs.realpathSync(candidate)
      if (!isRealPathInsideDir(realCandidate, realRoot)) continue
      const stat = fs.statSync(realCandidate)
      if (!stat.isFile() || stat.size > MAX_SPEC_FILE_BYTES) continue
      const content = fs.readFileSync(realCandidate, 'utf8')
      return parseOpenApiSpecContent(content, realCandidate)
    } catch {
      return null
    }
  }
  return null
}
