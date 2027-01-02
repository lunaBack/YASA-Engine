/**
 * Static parser and execution-aware catastrophic backtracking (ReDoS, CWE-1333)
 * analyzer for Python `re` and `regex` pattern strings.
 *
 * Detects three super-linear backtracking structures when a mandatory failing
 * continuation exists (e.g. `fullmatch`, `$`/`\Z` anchor, or trailing failing atom):
 * 1. `nested_quantifier`: unbounded quantifier wrapping an overlapping unbounded quantifier.
 * 2. `overlapping_alternation`: multi-char alternation inside an unbounded quantifier with
 *    ambiguous branch decomposition (excluding CPython single-char charset optimizations).
 * 3. `polynomial_backtracking`: adjacent (or nullable-separated) overlapping unbounded quantifiers.
 *
 * Malformed or overly complex patterns return `status: 'inconclusive'` rather than `'safe'`.
 */

export type EvilReason = 'nested_quantifier' | 'overlapping_alternation' | 'polynomial_backtracking'

export type PatternExecutionMode =
  | 'fullmatch'
  | 'search'
  | 'match'
  | 'findall'
  | 'finditer'
  | 'sub'
  | 'subn'
  | 'split'
  | 'compile'

export interface EvilPatternFinding {
  evil: true
  status: 'evil'
  reason: EvilReason
  detail: string
}

export interface SafePatternResult {
  evil: false
  status: 'safe'
}

export interface InconclusivePatternResult {
  evil: false
  status: 'inconclusive'
  detail: string
}

export type PatternAnalysisResult = EvilPatternFinding | SafePatternResult | InconclusivePatternResult

export interface PatternAnalyzeOptions {
  ignoreCase?: boolean
  verbose?: boolean
  dotAll?: boolean
  executionMode?: PatternExecutionMode
}

/** Placeholder sentinel representing an unknown `re.escape(...)` fragment in templates. */
export const ESCAPED_PLACEHOLDER = '\uE000'

const MAX_PATTERN_LENGTH = 4096
const MAX_PARSE_DEPTH = 48
const MAX_ALT_PAIR_COMPARISONS = 256
const MAX_DECOMP_STEPS = 48
const MAX_ANALYSIS_STEPS = 4096
const CHAR_CODE_LIMIT = 128
const ERR_STEP_BUDGET = 'Analysis step budget exceeded'

interface CharSet {
  flags: boolean[]
  hasNonAscii: boolean
  hasEscaped: boolean
}

interface SeqNode {
  kind: 'seq'
  items: RegexNode[]
}

interface AltNode {
  kind: 'alt'
  branches: RegexNode[]
}

interface GroupNode {
  kind: 'group'
  atomic: boolean
  lookaround: boolean
  body: RegexNode
}

interface QuantNode {
  kind: 'quant'
  min: number
  max: number | null
  possessive: boolean
  child: RegexNode
}

interface AtomNode {
  kind: 'atom'
  charset: CharSet
}

interface AnchorNode {
  kind: 'anchor'
  isEndAnchor: boolean
}

interface BackrefNode {
  kind: 'backref'
}

type RegexNode = SeqNode | AltNode | GroupNode | QuantNode | AtomNode | AnchorNode | BackrefNode

interface GroupHeaderMeta {
  atomic: boolean
  lookaround: boolean
  skipBody: boolean
  isBackref: boolean
  prevIgnore: boolean
  prevVerbose: boolean
  prevDotAll: boolean
}

interface AnalysisContext {
  steps: number
  altComparisons: number
  inconclusive?: string
}

/**
 * Create an empty character set.
 * @returns {CharSet} Empty set.
 */
function emptyCharSet(): CharSet {
  return { flags: new Array<boolean>(CHAR_CODE_LIMIT).fill(false), hasNonAscii: false, hasEscaped: false }
}

/**
 * Create a full character set covering ASCII, non-ASCII, and escaped placeholders.
 * @returns {CharSet} Universal set.
 */
function fullCharSet(): CharSet {
  return { flags: new Array<boolean>(CHAR_CODE_LIMIT).fill(true), hasNonAscii: true, hasEscaped: true }
}

/**
 * Create a character set representing an unknown `re.escape(...)` placeholder.
 * @returns {CharSet} Escaped placeholder set.
 */
function escapedPlaceholderSet(): CharSet {
  const set = emptyCharSet()
  set.hasEscaped = true
  return set
}

/**
 * Mark a single code point inside a character set.
 * @param set - Target set mutated in place.
 * @param code - Character code point.
 * @returns {void}
 */
function addCodePoint(set: CharSet, code: number): void {
  if (code < 0) return
  if (code === ESCAPED_PLACEHOLDER.charCodeAt(0)) {
    set.hasEscaped = true
    return
  }
  if (code >= CHAR_CODE_LIMIT) {
    set.hasNonAscii = true
    return
  }
  set.flags[code] = true
}

/**
 * Fold ASCII uppercase/lowercase counterpart into the set.
 * @param set - Target set mutated in place.
 * @param code - ASCII code point.
 * @returns {void}
 */
function foldAsciiCase(set: CharSet, code: number): void {
  if (code >= 65 && code <= 90) addCodePoint(set, code + 32)
  else if (code >= 97 && code <= 122) addCodePoint(set, code - 32)
}

/**
 * Add an inclusive code point range to a character set.
 * @param set - Target set mutated in place.
 * @param start - Range start code point.
 * @param end - Range end code point.
 * @param ignoreCase - Whether to fold ASCII case for letters.
 * @returns {void}
 */
function addRange(set: CharSet, start: number, end: number, ignoreCase = false): void {
  const lo = Math.min(start, end)
  const hi = Math.max(start, end)
  const asciiHi = Math.min(hi, CHAR_CODE_LIMIT - 1)
  for (let c = Math.max(0, lo); c <= asciiHi; c++) {
    addCodePoint(set, c)
    if (ignoreCase) foldAsciiCase(set, c)
  }
  if (hi >= CHAR_CODE_LIMIT) set.hasNonAscii = true
}

/**
 * Build a character set from inclusive ASCII ranges.
 * @param ranges - Array of `[start, end]` pairs.
 * @returns {CharSet} Populated character set.
 */
function buildCharSetFromRanges(ranges: Array<[number, number]>): CharSet {
  const set = emptyCharSet()
  for (const [s, e] of ranges) addRange(set, s, e)
  return set
}

/**
 * Build a character set from literal single-character strings.
 * @param chars - Literal characters.
 * @returns {CharSet} Populated character set.
 */
function buildCharSetFromChars(chars: string[]): CharSet {
  const set = emptyCharSet()
  for (const ch of chars) addCodePoint(set, ch.charCodeAt(0))
  return set
}

/**
 * Clone a character set.
 * @param src - Source set.
 * @returns {CharSet} Cloned copy.
 */
function cloneCharSet(src: CharSet): CharSet {
  return { flags: src.flags.slice(), hasNonAscii: src.hasNonAscii, hasEscaped: src.hasEscaped }
}

/**
 * Return the complement of a character set.
 * @param src - Input set.
 * @param allowNonAscii - Whether non-ASCII is included in the complement.
 * @returns {CharSet} Complemented set.
 */
function buildComplement(src: CharSet, allowNonAscii: boolean): CharSet {
  return { flags: src.flags.map((present) => !present), hasNonAscii: allowNonAscii, hasEscaped: true }
}

/**
 * Merge `src` into `dst` in place.
 * @param dst - Destination set.
 * @param src - Source set.
 * @returns {void}
 */
function unionInto(dst: CharSet, src: CharSet): void {
  for (let i = 0; i < CHAR_CODE_LIMIT; i++) {
    if (src.flags[i]) dst.flags[i] = true
  }
  if (src.hasNonAscii) dst.hasNonAscii = true
  if (src.hasEscaped) dst.hasEscaped = true
}

/**
 * Check whether two character sets share at least one character.
 * An escaped placeholder matches itself and any broad wildcard/class conservatively.
 * @param a - First character set.
 * @param b - Second character set.
 * @returns {boolean} True when intersection is non-empty.
 */
function charSetsIntersect(a: CharSet, b: CharSet): boolean {
  if (a.hasEscaped && b.hasEscaped) return true
  for (let i = 0; i < CHAR_CODE_LIMIT; i++) {
    if (a.flags[i] && b.flags[i]) return true
  }
  return a.hasNonAscii && b.hasNonAscii
}

const DIGITS = buildCharSetFromRanges([[48, 57]])
const WORD_ASCII = buildCharSetFromRanges([
  [48, 57],
  [65, 90],
  [95, 95],
  [97, 122],
])
const SPACE_ASCII = buildCharSetFromChars([' ', '\t', '\n', '\r', '\f', '\v'])
const DOT_NO_NEWLINE = buildComplement(buildCharSetFromChars(['\n']), true)

/**
 * Resolve shorthand character classes (`\d`, `\D`, `\w`, `\W`, `\s`, `\S`).
 * @param ch - Escape code letter.
 * @returns {CharSet | undefined} Matching character set if shorthand.
 */
function resolveShorthandEscape(ch: string): CharSet | undefined {
  switch (ch) {
    case 'd':
      return cloneCharSet(DIGITS)
    case 'D':
      return buildComplement(DIGITS, true)
    case 'w':
      return cloneCharSet(WORD_ASCII)
    case 'W':
      return buildComplement(WORD_ASCII, false)
    case 's':
      return cloneCharSet(SPACE_ASCII)
    case 'S':
      return buildComplement(SPACE_ASCII, true)
    default:
      return undefined
  }
}

/**
 * Map simple control escapes to their character codes.
 * @param ch - Escape character.
 * @returns {number} Character code point.
 */
function resolveControlEscapeCode(ch: string): number {
  const map: Record<string, number> = { n: 10, r: 13, t: 9, f: 12, v: 11, '0': 0 }
  return map[ch] ?? ch.charCodeAt(0)
}

/**
 * Consume exactly `count` hex digits starting at `src[pos]`.
 * @param src - Input pattern string.
 * @param pos - Cursor index.
 * @param count - Required hex digit count.
 * @returns {number | undefined} Parsed code point or undefined if invalid.
 */
function readHexCodePoint(src: string, pos: number, count: number): number | undefined {
  if (pos + count > src.length) return undefined
  const slice = src.slice(pos, pos + count)
  if (!/^[0-9a-fA-F]+$/.test(slice)) return undefined
  return parseInt(slice, 16)
}

/**
 * Recursive-descent parser for a Python `re`/`regex` pattern string.
 */
class RegexParser {
  private readonly src: string

  private pos = 0

  private ignoreCase: boolean

  private verbose: boolean

  private dotAll: boolean

  private depth = 0

  public inconclusiveReason?: string

  /**
   * Construct a parser for `src`.
   * @param src - Raw pattern string.
   * @param options - Optional compile flags.
   */
  constructor(src: string, options: PatternAnalyzeOptions) {
    this.src = src
    this.ignoreCase = Boolean(options.ignoreCase)
    this.verbose = Boolean(options.verbose)
    this.dotAll = Boolean(options.dotAll)
  }

  /**
   * Parse the entire pattern and flag unmatched closing parens or errors as inconclusive.
   * @returns {RegexNode} Parsed AST root.
   */
  parse(): RegexNode {
    const root = this.parseAlternation()
    if (!this.inconclusiveReason && this.pos < this.src.length) {
      this.inconclusiveReason = `Unexpected trailing token at offset ${this.pos}`
    }
    return root
  }

  /**
   * Record an inconclusive parse condition if none is already recorded.
   * @param reason - Human-readable diagnostic.
   * @returns {void}
   */
  private fail(reason: string): void {
    if (!this.inconclusiveReason) this.inconclusiveReason = reason
  }

  /**
   * Skip whitespace and `#` comments when verbose (`(?x)`) mode is enabled.
   * @returns {void}
   */
  private skipVerboseTrivia(): void {
    if (!this.verbose) return
    while (this.pos < this.src.length) {
      const ch = this.src[this.pos]
      if (ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r') {
        this.pos++
        continue
      }
      if (ch === '#') {
        while (this.pos < this.src.length && this.src[this.pos] !== '\n') this.pos++
        continue
      }
      break
    }
  }

  /**
   * Parse `|`-separated alternation branches.
   * @returns {RegexNode} Single branch or `AltNode`.
   */
  private parseAlternation(): RegexNode {
    const branches: RegexNode[] = [this.parseSequence()]
    while (this.pos < this.src.length && this.src[this.pos] === '|' && !this.inconclusiveReason) {
      this.pos++
      branches.push(this.parseSequence())
    }
    return branches.length === 1 ? branches[0] : { kind: 'alt', branches }
  }

  /**
   * Parse a sequence of quantified atoms.
   * @returns {SeqNode} Sequence node.
   */
  private parseSequence(): SeqNode {
    const items: RegexNode[] = []
    while (this.pos < this.src.length && !this.inconclusiveReason) {
      const atom = this.parseAtom()
      if (!atom) break
      items.push(this.parseQuantifier(atom))
    }
    return { kind: 'seq', items }
  }

  /**
   * Parse a single primary atom at `this.pos`.
   * @returns {RegexNode | undefined} Parsed atom or undefined at group/input end.
   */
  private parseAtom(): RegexNode | undefined {
    this.skipVerboseTrivia()
    if (this.pos >= this.src.length || this.inconclusiveReason) return undefined
    const ch = this.src[this.pos]
    if (ch === ')' || ch === '|') return undefined
    this.pos++
    if (ch === '(') return this.parseGroup()
    if (ch === '[') return this.parseCharClass()
    if (ch === '.') return { kind: 'atom', charset: this.dotAll ? fullCharSet() : cloneCharSet(DOT_NO_NEWLINE) }
    if (ch === '^') return { kind: 'anchor', isEndAnchor: false }
    if (ch === '$') return { kind: 'anchor', isEndAnchor: true }
    if (ch === '\\') return this.parseEscapedAtom()
    if (ch === ESCAPED_PLACEHOLDER) return { kind: 'atom', charset: escapedPlaceholderSet() }
    const set = emptyCharSet()
    const code = ch.charCodeAt(0)
    addCodePoint(set, code)
    if (this.ignoreCase) foldAsciiCase(set, code)
    return { kind: 'atom', charset: set }
  }

  /**
   * Parse an escaped sequence following `\`.
   * @returns {RegexNode} Parsed escape node.
   */
  private parseEscapedAtom(): RegexNode {
    if (this.pos >= this.src.length) {
      this.fail('Trailing unescaped backslash')
      return { kind: 'anchor', isEndAnchor: false }
    }
    const esc = this.src[this.pos++]
    const special = this.parseSpecialEscape(esc)
    if (special) return special
    const set = emptyCharSet()
    const code = resolveControlEscapeCode(esc)
    addCodePoint(set, code)
    if (this.ignoreCase) foldAsciiCase(set, code)
    return { kind: 'atom', charset: set }
  }

  /**
   * Handle shorthand classes, anchors, octal escapes, numeric backrefs, and hex/unicode escapes.
   * @param esc - Escape selector character.
   * @returns {RegexNode | undefined} Parsed special escape or undefined for plain literal.
   */
  private parseSpecialEscape(esc: string): RegexNode | undefined {
    const shorthand = resolveShorthandEscape(esc)
    if (shorthand) return { kind: 'atom', charset: shorthand }
    if (esc === 'Z' || esc === 'z') return { kind: 'anchor', isEndAnchor: true }
    if (esc === 'A' || esc === 'b' || esc === 'B') return { kind: 'anchor', isEndAnchor: false }
    if (esc >= '0' && esc <= '9') return this.parseOctalOrBackref(esc)
    return this.parseUnicodeOrHexEscape(esc)
  }

  /**
   * Distinguish Python octal escapes (`\0`, `\012`, `\100`..`\377`) from numeric backreferences.
   * @param firstDigit - First digit after `\`.
   * @returns {RegexNode} `AtomNode` for octal escape or `BackrefNode` for backreference.
   */
  private parseOctalOrBackref(firstDigit: string): RegexNode {
    const isOct = (c: string | undefined): boolean => c !== undefined && c >= '0' && c <= '7'
    if (firstDigit === '0') {
      let digits = firstDigit
      while (digits.length < 3 && isOct(this.src[this.pos])) digits += this.src[this.pos++]
      const set = emptyCharSet()
      addCodePoint(set, parseInt(digits, 8))
      return { kind: 'atom', charset: set }
    }
    if (firstDigit <= '3' && isOct(this.src[this.pos]) && isOct(this.src[this.pos + 1])) {
      const oct = firstDigit + this.src[this.pos] + this.src[this.pos + 1]
      this.pos += 2
      const set = emptyCharSet()
      const cp = parseInt(oct, 8)
      addCodePoint(set, cp)
      if (this.ignoreCase) foldAsciiCase(set, cp)
      return { kind: 'atom', charset: set }
    }
    if (this.src[this.pos] >= '0' && this.src[this.pos] <= '9') this.pos++
    return { kind: 'backref' }
  }

  /**
   * Parse `\xHH`, `\uHHHH`, `\UHHHHHHHH`, and `\N{name}` escapes.
   * @param esc - Escape letter.
   * @returns {RegexNode | undefined} Atom node or undefined if not a hex/unicode escape.
   */
  private parseUnicodeOrHexEscape(esc: string): RegexNode | undefined {
    const widths: Record<string, number> = { x: 2, u: 4, U: 8 }
    if (esc in widths) {
      const width = widths[esc]
      const cp = readHexCodePoint(this.src, this.pos, width)
      if (cp === undefined) {
        this.fail(`Malformed \\${esc} escape at offset ${this.pos}`)
        return { kind: 'anchor', isEndAnchor: false }
      }
      this.pos += width
      const set = emptyCharSet()
      addCodePoint(set, cp)
      if (this.ignoreCase) foldAsciiCase(set, cp)
      return { kind: 'atom', charset: set }
    }
    if (esc === 'N') {
      if (this.src[this.pos] !== '{') {
        this.fail(`Malformed \\N escape at offset ${this.pos}`)
        return { kind: 'anchor', isEndAnchor: false }
      }
      const end = this.src.indexOf('}', this.pos + 1)
      if (end < 0) {
        this.fail(`Unclosed \\N{...} escape at offset ${this.pos}`)
        return { kind: 'anchor', isEndAnchor: false }
      }
      this.pos = end + 1
      this.fail('Unsupported named Unicode escape \\N{...}')
      return { kind: 'anchor', isEndAnchor: false }
    }
    return undefined
  }

  /**
   * Parse a parenthesized group starting after `(`.
   * @returns {RegexNode} Group or anchor node.
   */
  private parseGroup(): RegexNode {
    if (this.depth >= MAX_PARSE_DEPTH) {
      this.fail('Maximum regex nesting depth exceeded')
      return { kind: 'anchor', isEndAnchor: false }
    }
    this.depth++
    let meta: GroupHeaderMeta = this.baseGroupMeta()
    if (this.pos < this.src.length && this.src[this.pos] === '?') {
      this.pos++
      meta = this.parseGroupHeader()
    }
    if (meta.skipBody || this.inconclusiveReason) {
      this.depth--
      return meta.isBackref ? { kind: 'backref' } : { kind: 'anchor', isEndAnchor: false }
    }
    const body = this.parseAlternation()
    if (this.pos >= this.src.length || this.src[this.pos] !== ')') {
      this.fail('Unmatched opening parenthesis')
    } else {
      this.pos++
    }
    this.ignoreCase = meta.prevIgnore
    this.verbose = meta.prevVerbose
    this.dotAll = meta.prevDotAll
    this.depth--
    return { kind: 'group', atomic: meta.atomic, lookaround: meta.lookaround, body }
  }

  /**
   * Create default group header metadata snapshot.
   * @returns {GroupHeaderMeta} Default metadata.
   */
  private baseGroupMeta(): GroupHeaderMeta {
    return {
      atomic: false,
      lookaround: false,
      skipBody: false,
      isBackref: false,
      prevIgnore: this.ignoreCase,
      prevVerbose: this.verbose,
      prevDotAll: this.dotAll,
    }
  }

  /**
   * Parse inline group header flags after `(?`.
   * @returns {GroupHeaderMeta} Group metadata.
   */
  private parseGroupHeader(): GroupHeaderMeta {
    const meta = this.baseGroupMeta()
    const ch = this.src[this.pos]
    if (ch === ':') {
      this.pos++
      return meta
    }
    if (ch === '>') {
      this.pos++
      return { ...meta, atomic: true }
    }
    if (ch === '#') {
      const end = this.src.indexOf(')', this.pos + 1)
      if (end < 0) this.fail('Unclosed inline comment')
      else this.pos = end + 1
      return { ...meta, skipBody: true }
    }
    return this.parseSpecialGroupHeader(meta)
  }

  /**
   * Parse lookaround, named group, named backref, and inline-flag headers after `(?`.
   * @param meta - Base metadata snapshot.
   * @returns {GroupHeaderMeta} Updated group metadata.
   */
  private parseSpecialGroupHeader(meta: GroupHeaderMeta): GroupHeaderMeta {
    const rest = this.src.slice(this.pos)
    if (rest.startsWith('=') || rest.startsWith('!') || rest.startsWith('<=') || rest.startsWith('<!')) {
      this.pos += rest.startsWith('<') ? 2 : 1
      return { ...meta, lookaround: true }
    }
    if (rest.startsWith('P<') || rest.startsWith('P=')) {
      const closeCh = rest.startsWith('P<') ? '>' : ')'
      const end = this.src.indexOf(closeCh, this.pos + 2)
      if (end < 0) {
        this.fail('Malformed named group or backreference')
        return { ...meta, skipBody: true }
      }
      this.pos = end + 1
      return { ...meta, skipBody: closeCh === ')', isBackref: closeCh === ')' }
    }
    return this.parseInlineFlagHeader(rest, meta)
  }

  /**
   * Parse `(?aiLmsux-imsx)` or `(?aiLmsux-imsx:...)` headers.
   * @param rest - Remaining source slice after `(?`.
   * @param meta - Base metadata snapshot.
   * @returns {GroupHeaderMeta} Updated metadata.
   */
  private parseInlineFlagHeader(rest: string, meta: GroupHeaderMeta): GroupHeaderMeta {
    const flagMatch = /^([aiLmsux]*)(?:-([imsx]+))?([:)])/.exec(rest)
    if (!flagMatch || (flagMatch[1] === '' && !flagMatch[2])) {
      this.fail(`Unsupported inline group syntax at offset ${this.pos}`)
      return { ...meta, skipBody: true }
    }
    this.applyInlineFlags(flagMatch[1], flagMatch[2] ?? '')
    this.pos += flagMatch[0].length
    return { ...meta, skipBody: flagMatch[3] === ')' }
  }

  /**
   * Apply inline flag toggles to parser state.
   * @param added - Enabled flag letters.
   * @param removed - Disabled flag letters.
   * @returns {void}
   */
  private applyInlineFlags(added: string, removed: string): void {
    if (added.includes('i')) this.ignoreCase = true
    if (removed.includes('i')) this.ignoreCase = false
    if (added.includes('x')) this.verbose = true
    if (removed.includes('x')) this.verbose = false
    if (added.includes('s')) this.dotAll = true
    if (removed.includes('s')) this.dotAll = false
  }

  /**
   * Parse an optional quantifier (`*`, `+`, `?`, `{m,n}`) plus lazy/possessive modifier.
   * @param atom - Preceding regex node.
   * @returns {RegexNode} Either `atom` or a wrapping `QuantNode`.
   */
  private parseQuantifier(atom: RegexNode): RegexNode {
    if (atom.kind === 'anchor') return atom
    this.skipVerboseTrivia()
    const bounds = this.readQuantBounds()
    if (!bounds) return atom
    let possessive = false
    if (this.pos < this.src.length) {
      const mod = this.src[this.pos]
      if (mod === '?') this.pos++
      else if (mod === '+') {
        this.pos++
        possessive = true
      }
    }
    return { kind: 'quant', min: bounds.min, max: bounds.max, possessive, child: atom }
  }

  /**
   * Read `*`, `+`, `?`, or `{m,n}` quantifier bounds at the cursor.
   * @returns {{ min: number; max: number | null } | undefined} Bounds if present.
   */
  private readQuantBounds(): { min: number; max: number | null } | undefined {
    if (this.pos >= this.src.length) return undefined
    const ch = this.src[this.pos]
    if (ch === '*') {
      this.pos++
      return { min: 0, max: null }
    }
    if (ch === '+') {
      this.pos++
      return { min: 1, max: null }
    }
    if (ch === '?') {
      this.pos++
      return { min: 0, max: 1 }
    }
    if (ch === '{') return this.parseBraceQuantifier()
    return undefined
  }

  /**
   * Parse a brace quantifier `{m}`, `{m,}`, or `{m,n}` starting at `{`.
   * @returns {{ min: number; max: number | null } | undefined} Bounds if valid.
   */
  private parseBraceQuantifier(): { min: number; max: number | null } | undefined {
    const match = /^\{(\d+)(?:,(\d*))?\}/.exec(this.src.slice(this.pos))
    if (!match) return undefined
    this.pos += match[0].length
    const min = parseInt(match[1], 10)
    if (match[2] === undefined) return { min, max: min }
    if (match[2] === '') return { min, max: null }
    const max = parseInt(match[2], 10)
    if (max < min) {
      this.fail('Quantifier upper bound is less than lower bound')
      return undefined
    }
    return { min, max }
  }

  /**
   * Parse a `[...]` character class into an `AtomNode`.
   * @returns {AtomNode} Parsed character class atom.
   */
  private parseCharClass(): AtomNode {
    const negated = this.pos < this.src.length && this.src[this.pos] === '^'
    if (negated) this.pos++
    const set = emptyCharSet()
    let first = true
    let closed = false
    while (this.pos < this.src.length) {
      if (!first && this.src[this.pos] === ']') {
        this.pos++
        closed = true
        break
      }
      first = false
      this.consumeCharClassEntry(set)
    }
    if (!closed) this.fail('Unclosed character class')
    return { kind: 'atom', charset: negated ? buildComplement(set, true) : set }
  }

  /**
   * Consume one literal, escape, or range entry inside a character class.
   * @param set - Target character set mutated in place.
   * @returns {void}
   */
  private consumeCharClassEntry(set: CharSet): void {
    const tok = this.readCharClassToken()
    if (!tok) return
    if (tok.set) {
      unionInto(set, tok.set)
      return
    }
    const startCode = tok.code ?? 0
    if (this.tryConsumeClassRange(set, startCode)) return
    addCodePoint(set, startCode)
    if (this.ignoreCase) foldAsciiCase(set, startCode)
  }

  /**
   * Read a single character or escape sequence inside `[...]`, aligning `\N{...}` and octal escapes.
   * @returns {{ code?: number; set?: CharSet } | undefined} Code point or shorthand set.
   */
  private readCharClassToken(): { code?: number; set?: CharSet } | undefined {
    if (this.pos >= this.src.length) return undefined
    const ch = this.src[this.pos++]
    if (ch !== '\\') return { code: ch.charCodeAt(0) }
    if (this.pos >= this.src.length) {
      this.fail('Trailing backslash inside character class')
      return undefined
    }
    const esc = this.src[this.pos++]
    const shorthand = resolveShorthandEscape(esc)
    if (shorthand) return { set: shorthand }
    if (esc === 'N') {
      const end = this.src[this.pos] === '{' ? this.src.indexOf('}', this.pos + 1) : -1
      if (end >= 0) this.pos = end + 1
      this.fail('Unsupported named Unicode escape \\N{...} in character class')
      return undefined
    }
    return this.readCharClassCodeEscape(esc)
  }

  /**
   * Read a hex/unicode/octal/control code-point escape inside `[...]`.
   * @param esc - Escape selector character.
   * @returns {{ code?: number }} Resolved code point if valid.
   */
  private readCharClassCodeEscape(esc: string): { code?: number } {
    const widths: Record<string, number> = { x: 2, u: 4, U: 8 }
    if (esc in widths) {
      const cp = readHexCodePoint(this.src, this.pos, widths[esc])
      if (cp !== undefined) {
        this.pos += widths[esc]
        return { code: cp }
      }
      this.fail(`Malformed \\${esc} escape in character class`)
      return {}
    }
    if (esc >= '0' && esc <= '7') {
      let digits = esc
      while (digits.length < 3 && this.src[this.pos] >= '0' && this.src[this.pos] <= '7') {
        digits += this.src[this.pos++]
      }
      return { code: parseInt(digits, 8) }
    }
    return { code: resolveControlEscapeCode(esc) }
  }

  /**
   * Try to parse a `-<end>` character range starting at current cursor.
   * @param set - Target character set.
   * @param startCode - Starting character code.
   * @returns {boolean} True if a range was consumed.
   */
  private tryConsumeClassRange(set: CharSet, startCode: number): boolean {
    if (this.pos + 1 >= this.src.length) return false
    if (this.src[this.pos] !== '-' || this.src[this.pos + 1] === ']') return false
    const saved = this.pos
    this.pos++
    const endTok = this.readCharClassToken()
    if (!endTok || endTok.code === undefined) {
      this.pos = saved
      return false
    }
    if (endTok.code < startCode) {
      this.fail('Character class range out of order')
      return true
    }
    addRange(set, startCode, endTok.code, this.ignoreCase)
    return true
  }
}

/**
 * Return whether a regex AST node can match the empty string.
 * @param node - Regex AST node.
 * @returns {boolean} True when nullable.
 */
function isNullable(node: RegexNode): boolean {
  switch (node.kind) {
    case 'anchor':
    case 'backref':
      return true
    case 'atom':
      return false
    case 'quant':
      return node.min === 0 || isNullable(node.child)
    case 'group':
      return node.lookaround || isNullable(node.body)
    case 'seq':
      return node.items.every(isNullable)
    case 'alt':
      return node.branches.some(isNullable)
    default:
      return false
  }
}

/**
 * Return true when `node` enforces a failing continuation (non-nullable token or `$`/`\Z` anchor).
 * @param node - Regex AST node.
 * @returns {boolean} True if node can fail at end/suffix and force backtracking.
 */
function canForceBacktrack(node: RegexNode): boolean {
  switch (node.kind) {
    case 'anchor':
      return node.isEndAnchor
    case 'atom':
      return true
    case 'quant':
      return node.min > 0 && canForceBacktrack(node.child)
    case 'group':
      return canForceBacktrack(node.body)
    case 'seq':
      return node.items.some(canForceBacktrack)
    case 'alt':
      return node.branches.every(canForceBacktrack)
    default:
      return false
  }
}

/**
 * Recursively accumulate characters matched by `node` into `out`.
 * @param node - Regex AST node.
 * @param out - Destination set.
 * @returns {void}
 */
function addNodeCharSet(node: RegexNode, out: CharSet): void {
  if (node.kind === 'atom') unionInto(out, node.charset)
  else if (node.kind === 'quant') addNodeCharSet(node.child, out)
  else if (node.kind === 'group' && !node.lookaround) addNodeCharSet(node.body, out)
  else if (node.kind === 'seq') node.items.forEach((item) => addNodeCharSet(item, out))
  else if (node.kind === 'alt') node.branches.forEach((br) => addNodeCharSet(br, out))
  else if (node.kind === 'backref') unionInto(out, fullCharSet())
}

/**
 * Compute the union of all character sets that can be matched inside a node.
 * @param node - Regex AST node.
 * @returns {CharSet} Aggregated character set.
 */
function collectCharSet(node: RegexNode): CharSet {
  const out = emptyCharSet()
  addNodeCharSet(node, out)
  return out
}

/**
 * Recursively accumulate first-character sets into `out`.
 * @param node - Regex AST node.
 * @param out - Destination set.
 * @returns {void}
 */
function addFirstCharSet(node: RegexNode, out: CharSet): void {
  if (node.kind === 'atom') unionInto(out, node.charset)
  else if (node.kind === 'quant') addFirstCharSet(node.child, out)
  else if (node.kind === 'group' && !node.lookaround) addFirstCharSet(node.body, out)
  else if (node.kind === 'alt') node.branches.forEach((br) => addFirstCharSet(br, out))
  else if (node.kind === 'backref') unionInto(out, fullCharSet())
  else if (node.kind === 'seq') {
    for (const item of node.items) {
      addFirstCharSet(item, out)
      if (!isNullable(item)) break
    }
  }
}

/**
 * Compute the set of characters that can appear as the first consumed char of `node`.
 * @param node - Regex AST node.
 * @returns {CharSet} First-char set.
 */
function firstCharSet(node: RegexNode): CharSet {
  const out = emptyCharSet()
  addFirstCharSet(node, out)
  return out
}

/**
 * Append simple atom charsets from `node` into `out`.
 * @param node - Regex AST node.
 * @param out - Output list.
 * @returns {boolean} False if node cannot be cleanly flattened.
 */
function appendSimpleAtoms(node: RegexNode, out: CharSet[]): boolean {
  if (out.length > 32) return false
  if (node.kind === 'anchor') return true
  if (node.kind === 'atom') {
    out.push(node.charset)
    return true
  }
  if (node.kind === 'group' && !node.lookaround) return appendSimpleAtoms(node.body, out)
  if (node.kind === 'seq') return node.items.every((item) => appendSimpleAtoms(item, out))
  return false
}

/**
 * Flatten a regex branch into a sequence of literal/class character sets.
 * @param node - Branch AST node.
 * @returns {CharSet[] | undefined} Flattened sequence or undefined if complex.
 */
function flattenSimpleBranch(node: RegexNode): CharSet[] | undefined {
  const out: CharSet[] = []
  return appendSimpleAtoms(node, out) ? out : undefined
}

/**
 * Check whether two flat character-set prefixes intersect at every overlapping position.
 * @param a - Shorter sequence.
 * @param b - Longer sequence.
 * @returns {boolean} True when `a` matches the prefix of `b`.
 */
function prefixMatches(a: CharSet[], b: CharSet[]): boolean {
  const minLen = Math.min(a.length, b.length)
  for (let i = 0; i < minLen; i++) {
    if (!charSetsIntersect(a[i], b[i])) return false
  }
  return minLen > 0
}

/**
 * Expand one BFS queue entry against candidate branches.
 * @param cur - Current suffix sequence.
 * @param allBranches - Flattened candidate branches.
 * @param queue - BFS queue updated in place.
 * @returns {boolean} True if an exact decomposition reaches empty remainder.
 */
function expandDecompStep(cur: CharSet[], allBranches: CharSet[][], queue: CharSet[][]): boolean {
  for (const br of allBranches) {
    if (br.length === 0 || !prefixMatches(cur, br)) continue
    const next = cur.length >= br.length ? cur.slice(br.length) : br.slice(cur.length)
    if (next.length === 0) return true
    queue.push(next)
  }
  return false
}

/**
 * Check whether a remaining suffix sequence `rem` can lead to an ambiguous decomposition
 * using any concatenation of `allBranches` (bounded BFS).
 * @param rem - Initial leftover character-set sequence.
 * @param allBranches - Flattened candidate branches from the alternation.
 * @param ctx - Analysis budget context.
 * @returns {boolean} True when `rem` decomposes ambiguously across branches.
 */
function suffixIsAmbiguous(rem: CharSet[], allBranches: CharSet[][], ctx: AnalysisContext): boolean {
  const queue: CharSet[][] = [rem]
  let steps = 0
  while (queue.length > 0 && steps < MAX_DECOMP_STEPS) {
    steps++
    const cur = queue.shift() as CharSet[]
    if (cur.length === 0 || expandDecompStep(cur, allBranches, queue)) return true
  }
  if (queue.length > 0) ctx.inconclusive = 'Alternation suffix decomposition budget exceeded'
  return false
}

/**
 * Check whether two flattened alternation branches create ambiguous repeated decomposition.
 * @param a - First branch.
 * @param b - Second branch.
 * @param allBranches - All flattened branches in the alternation.
 * @param ctx - Analysis budget context.
 * @returns {boolean} True if ambiguous.
 */
function flatPairIsAmbiguous(a: CharSet[], b: CharSet[], allBranches: CharSet[][], ctx: AnalysisContext): boolean {
  if (a.length === 0 || b.length === 0 || !prefixMatches(a, b)) return false
  if (a.length === b.length) return true
  const rem = a.length < b.length ? b.slice(a.length) : a.slice(b.length)
  return suffixIsAmbiguous(rem, allBranches, ctx)
}

/**
 * Compare one pair of alternation branches for ambiguous overlap.
 * @param alt - Alternation node.
 * @param flats - Flattened branch cache.
 * @param validFlats - Non-empty flattened branches.
 * @param i - First branch index.
 * @param j - Second branch index.
 * @param ctx - Analysis budget context.
 * @returns {boolean} True when pair is ambiguous.
 */
function pairIsAmbiguous(
  alt: AltNode,
  flats: Array<CharSet[] | undefined>,
  validFlats: CharSet[][],
  i: number,
  j: number,
  ctx: AnalysisContext
): boolean {
  const fa = flats[i]
  const fb = flats[j]
  if (fa && fb) return flatPairIsAmbiguous(fa, fb, validFlats, ctx)
  return charSetsIntersect(firstCharSet(alt.branches[i]), firstCharSet(alt.branches[j]))
}

/**
 * Check whether an alternation node inside an unbounded quantifier is exponentially ambiguous.
 * Single-character-only alternations are excluded because CPython compiles them to charsets.
 * @param alt - Alternation node.
 * @param ctx - Analysis budget context.
 * @returns {boolean} True if overlapping ambiguous alternation is detected.
 */
function checkAltAmbiguous(alt: AltNode, ctx: AnalysisContext): boolean {
  const flats = alt.branches.map(flattenSimpleBranch)
  if (flats.every((f) => f && f.length === 1)) return false
  const validFlats = flats.filter((f): f is CharSet[] => Boolean(f && f.length > 0))
  for (let i = 0; i < alt.branches.length; i++) {
    for (let j = i + 1; j < alt.branches.length; j++) {
      if (++ctx.altComparisons > MAX_ALT_PAIR_COMPARISONS) {
        ctx.inconclusive = 'Alternation comparison budget exceeded'
        return false
      }
      if (pairIsAmbiguous(alt, flats, validFlats, i, j, ctx)) return true
    }
  }
  return false
}

/**
 * Find the first evil regex finding produced by `visitor` over a node list.
 * @param nodes - Child regex AST nodes.
 * @param visitor - Per-node check callback.
 * @returns {EvilPatternFinding | undefined} First hit if any.
 */
function firstFindingInNodes(
  nodes: RegexNode[],
  visitor: (n: RegexNode) => EvilPatternFinding | undefined
): EvilPatternFinding | undefined {
  for (const n of nodes) {
    const hit = visitor(n)
    if (hit) return hit
  }
  return undefined
}

/**
 * Find an overlapping alternation inside a repeating loop body.
 * @param node - Loop body AST node.
 * @param ctx - Analysis budget context.
 * @returns {EvilPatternFinding | undefined} Finding if overlapping alternation exists.
 */
function findOverlappingAltInLoop(node: RegexNode, ctx: AnalysisContext): EvilPatternFinding | undefined {
  if (++ctx.steps > MAX_ANALYSIS_STEPS) {
    ctx.inconclusive = ERR_STEP_BUDGET
    return undefined
  }
  if (node.kind === 'group') {
    return node.atomic || node.lookaround ? undefined : findOverlappingAltInLoop(node.body, ctx)
  }
  if (node.kind === 'quant') {
    return node.possessive ? undefined : findOverlappingAltInLoop(node.child, ctx)
  }
  if (node.kind === 'seq') return firstFindingInNodes(node.items, (n) => findOverlappingAltInLoop(n, ctx))
  if (node.kind !== 'alt') return undefined
  if (checkAltAmbiguous(node, ctx)) {
    return {
      evil: true,
      status: 'evil',
      reason: 'overlapping_alternation',
      detail: 'Overlapping alternation branches inside unbounded quantifier',
    }
  }
  return firstFindingInNodes(node.branches, (n) => findOverlappingAltInLoop(n, ctx))
}

/**
 * Scan a sequence right-to-left checking nested quantifiers against exact follow-sets.
 * @param items - Sequence items inside an unbounded quantifier.
 * @param afterSet - Follow-set after the whole sequence.
 * @param afterIsMandatorySep - Whether a mandatory disjoint separator follows.
 * @param check - Recursive nested-quantifier checker.
 * @returns {boolean} True if an ambiguous nested quantifier is found.
 */
function seqHasNestedAmbiguousQuant(
  items: RegexNode[],
  afterSet: CharSet,
  afterIsMandatorySep: boolean,
  check: (n: RegexNode, follow: CharSet, hasSep: boolean) => boolean
): boolean {
  let followSet = cloneCharSet(afterSet)
  let followHasSep = afterIsMandatorySep
  for (let i = items.length - 1; i >= 0; i--) {
    const item = items[i]
    if (check(item, followSet, followHasSep)) return true
    if (!isNullable(item)) {
      followSet = firstCharSet(item)
      followHasSep = true
    } else {
      unionInto(followSet, firstCharSet(item))
    }
  }
  return false
}

/**
 * Check whether an unbounded inner quantifier inside `node` can overlap with its follow-set.
 * @param node - Node inside an outer unbounded quantifier.
 * @param afterSet - Character set reachable after `node` within the loop.
 * @param afterIsMandatorySep - True when a non-nullable disjoint separator follows.
 * @param ctx - Analysis budget context.
 * @returns {boolean} True when nested quantifier is ambiguous.
 */
function hasNestedAmbiguousQuant(
  node: RegexNode,
  afterSet: CharSet,
  afterIsMandatorySep: boolean,
  ctx: AnalysisContext
): boolean {
  if (++ctx.steps > MAX_ANALYSIS_STEPS) {
    ctx.inconclusive = ERR_STEP_BUDGET
    return false
  }
  if (node.kind === 'group') {
    return !(node.atomic || node.lookaround) && hasNestedAmbiguousQuant(node.body, afterSet, afterIsMandatorySep, ctx)
  }
  if (node.kind === 'quant') {
    if (node.possessive) return false
    const innerAmbiguous = !afterIsMandatorySep || charSetsIntersect(collectCharSet(node.child), afterSet)
    if (node.max === null && innerAmbiguous) return true
    return hasNestedAmbiguousQuant(node.child, afterSet, afterIsMandatorySep, ctx)
  }
  if (node.kind === 'alt') {
    return node.branches.some((br) => hasNestedAmbiguousQuant(br, afterSet, afterIsMandatorySep, ctx))
  }
  if (node.kind !== 'seq') return false
  return seqHasNestedAmbiguousQuant(node.items, afterSet, afterIsMandatorySep, (n, f, sep) =>
    hasNestedAmbiguousQuant(n, f, sep, ctx)
  )
}

/**
 * Return the `QuantNode` if `node` is (or trivially wraps) a non-possessive unbounded quantifier.
 * @param node - Candidate AST node.
 * @returns {QuantNode | undefined} Matching quantifier node.
 */
function unwrapUnboundedQuant(node: RegexNode): QuantNode | undefined {
  if (node.kind === 'quant') return !node.possessive && node.max === null ? node : undefined
  if (node.kind === 'group' && !node.atomic && !node.lookaround) return unwrapUnboundedQuant(node.body)
  return undefined
}

/**
 * Check a single `QuantNode` for exponential nested quantifier or overlapping alternation.
 * Only triggers when `hasFailingAfter` is true.
 * @param q - Outer quantifier node.
 * @param hasFailingAfter - True when a failing continuation or `$`/`fullmatch` follows.
 * @param ctx - Analysis budget context.
 * @returns {EvilPatternFinding | undefined} Finding if evil.
 */
function checkOuterQuantifier(
  q: QuantNode,
  hasFailingAfter: boolean,
  ctx: AnalysisContext
): EvilPatternFinding | undefined {
  if (q.possessive || q.max !== null || !hasFailingAfter) return undefined
  if (hasNestedAmbiguousQuant(q.child, firstCharSet(q.child), true, ctx)) {
    return {
      evil: true,
      status: 'evil',
      reason: 'nested_quantifier',
      detail: 'Unbounded quantifier wrapping overlapping unbounded quantifier',
    }
  }
  return findOverlappingAltInLoop(q.child, ctx)
}

/**
 * Check a `SeqNode` for adjacent (or nullable-separated) overlapping unbounded quantifiers
 * followed by a failing continuation.
 * @param seq - Sequence AST node.
 * @param hasFailingAfter - True when outer context enforces a failing continuation.
 * @returns {EvilPatternFinding | undefined} Finding if polynomial backtracking is found.
 */
function checkAdjacentUnbounded(seq: SeqNode, hasFailingAfter: boolean): EvilPatternFinding | undefined {
  const { items } = seq
  for (let i = 0; i < items.length; i++) {
    const first = unwrapUnboundedQuant(items[i])
    if (!first) continue
    const firstSet = collectCharSet(first.child)
    for (let j = i + 1; j < items.length; j++) {
      const second = unwrapUnboundedQuant(items[j])
      const tailFails = hasFailingAfter || items.slice(j + 1).some(canForceBacktrack)
      if (second && tailFails && charSetsIntersect(firstSet, collectCharSet(second.child))) {
        return {
          evil: true,
          status: 'evil',
          reason: 'polynomial_backtracking',
          detail: 'Adjacent overlapping unbounded quantifiers with failing continuation',
        }
      }
      if (!isNullable(items[j])) break
    }
  }
  return undefined
}

/**
 * Recursively walk a sequence right-to-left propagating `hasFailingAfter`.
 * @param items - Sequence items.
 * @param outerFails - Whether outer context enforces a failing continuation.
 * @param ctx - Analysis budget context.
 * @param walk - Recursive AST walker.
 * @returns {EvilPatternFinding | undefined} First finding if any.
 */
function walkSequenceWithTail(
  items: RegexNode[],
  outerFails: boolean,
  ctx: AnalysisContext,
  walk: (n: RegexNode, failsAfter: boolean, c: AnalysisContext) => EvilPatternFinding | undefined
): EvilPatternFinding | undefined {
  const adj = checkAdjacentUnbounded({ kind: 'seq', items }, outerFails)
  if (adj) return adj
  let failsAfter = outerFails
  for (let i = items.length - 1; i >= 0; i--) {
    const hit = walk(items[i], failsAfter, ctx)
    if (hit) return hit
    if (canForceBacktrack(items[i])) failsAfter = true
  }
  return undefined
}

/**
 * Recursively walk a parsed regex AST with execution-aware failing-continuation tracking.
 * @param node - Regex AST node.
 * @param hasFailingAfter - True when a failing continuation follows `node`.
 * @param ctx - Analysis budget context.
 * @returns {EvilPatternFinding | undefined} First detected evil pattern finding.
 */
function walkRegexAst(node: RegexNode, hasFailingAfter: boolean, ctx: AnalysisContext): EvilPatternFinding | undefined {
  if (++ctx.steps > MAX_ANALYSIS_STEPS) {
    ctx.inconclusive = ERR_STEP_BUDGET
    return undefined
  }
  if (node.kind === 'quant') {
    const innerFail = node.possessive ? false : hasFailingAfter
    return checkOuterQuantifier(node, hasFailingAfter, ctx) ?? walkRegexAst(node.child, innerFail, ctx)
  }
  if (node.kind === 'seq') return walkSequenceWithTail(node.items, hasFailingAfter, ctx, walkRegexAst)
  if (node.kind === 'alt') return firstFindingInNodes(node.branches, (br) => walkRegexAst(br, hasFailingAfter, ctx))
  if (node.kind === 'group') {
    return walkRegexAst(node.body, node.lookaround || node.atomic ? false : hasFailingAfter, ctx)
  }
  return undefined
}

/**
 * Analyze a statically known Python regex pattern for catastrophic backtracking risks.
 * @param pattern - Raw regex pattern string.
 * @param options - Compile flags and execution mode (`fullmatch`, `search`, `match`, etc.).
 * @returns {PatternAnalysisResult} Evil finding, safe verdict, or inconclusive status.
 */
export function analyzeRegexPattern(pattern: string, options: PatternAnalyzeOptions = {}): PatternAnalysisResult {
  if (!pattern) return { evil: false, status: 'safe' }
  if (pattern.length > MAX_PATTERN_LENGTH) {
    return { evil: false, status: 'inconclusive', detail: 'Pattern length exceeds static analysis limit' }
  }
  const parser = new RegexParser(pattern, options)
  const root = parser.parse()
  if (parser.inconclusiveReason) {
    return { evil: false, status: 'inconclusive', detail: parser.inconclusiveReason }
  }
  const mode = options.executionMode ?? 'fullmatch'
  const ctx: AnalysisContext = { steps: 0, altComparisons: 0 }
  const finding = walkRegexAst(root, mode === 'fullmatch', ctx)
  if (finding) return finding
  if (ctx.inconclusive) return { evil: false, status: 'inconclusive', detail: ctx.inconclusive }
  return { evil: false, status: 'safe' }
}
