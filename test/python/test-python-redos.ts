import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'
import { analyzeRegexPattern, ESCAPED_PLACEHOLDER } from '../../src/checker/taint/python/python-redos-pattern-analyzer'

const PythonAnalyzer = require('../../src/engine/analyzer/python/common/python-analyzer') as typeof import('../../src/engine/analyzer/python/common/python-analyzer')
const PythonRedosChecker = require('../../src/checker/taint/python/python-redos-checker')
const Config = require('../../src/config') as typeof import('../../src/config')
const TaintOutputStrategy = require('../../src/checker/common/output/taint-output-strategy')

const REPO_ROOT = path.resolve(__dirname, '../..')
const FIXTURES_DIR = path.join(__dirname, 'fixtures/redos')
const UAST4PY_PATH = process.env.UAST4PY_PATH || path.join(REPO_ROOT, 'deps/uast4py/uast4py')

interface SarifFlowLoc {
  location?: {
    message?: { text?: string }
    physicalLocation?: {
      artifactLocation?: { uri?: string }
      region?: { startLine?: number; startColumn?: number }
    }
  }
}

interface SarifResultLike {
  message?: { text?: string }
  sinkInfo?: {
    sinkRule?: string
    sinkAttribute?: string[]
  }
  entrypoint?: {
    functionName?: string
  }
  locations?: Array<{
    physicalLocation?: {
      artifactLocation?: { uri?: string }
      region?: { startLine?: number; startColumn?: number }
    }
  }>
  codeFlows?: Array<{
    threadFlows?: Array<{
      locations?: SarifFlowLoc[]
    }>
  }>
}

interface ExpectedFinding {
  line: number
  sourceLine?: number
  col?: number
  uriSuffix: string
  sinkRule: string
  cwe: string
  entrypointName: string
}

interface ScanResult {
  registeredIds: string[]
  parsedFileCount: number
  sarifResults: SarifResultLike[]
  sarifExists: boolean
}

function copyFixtureToTemp(fixtureName: string): string {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-py-redos-'))
  fs.copyFileSync(path.join(FIXTURES_DIR, fixtureName), path.join(tmpDir, fixtureName))
  return tmpDir
}

function writeTempFiles(files: Record<string, string>): string {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-py-redos-tmp-'))
  for (const [relPath, content] of Object.entries(files)) {
    const full = path.join(tmpDir, relPath)
    fs.mkdirSync(path.dirname(full), { recursive: true })
    fs.writeFileSync(full, content, 'utf8')
  }
  return tmpDir
}

async function scanDirectory(sourceDir: string, expectSarif: boolean): Promise<ScanResult> {
  const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-py-redos-report-'))
  const prevMainDir = Config.maindir
  const prevMainDirPrefix = Config.maindirPrefix
  const prevReportDir = Config.reportDir
  const prevLanguage = Config.language
  const prevAnalyzer = Config.analyzer
  const prevRuleConfigFile = Config.ruleConfigFile
  try {
    Config.maindir = sourceDir
    Config.maindirPrefix = `${sourceDir}/`
    Config.reportDir = reportDir
    Config.language = 'python'
    Config.analyzer = 'PythonAnalyzer'
    Config.ruleConfigFile = ''

    const analyzer = new PythonAnalyzer({
      checkerIds: [],
      checkerPackIds: ['taint-flow-python-redos'],
      printers: [],
      language: 'python',
      uastSDKPath: UAST4PY_PATH,
      maindir: sourceDir,
      reportDir,
      ruleConfigFile: '',
    }) as any

    await analyzer.analyzeProject(sourceDir)
    const resultManager = analyzer.checkerManager.getResultManager()
    const sarifPath = path.join(reportDir, 'report.sarif')
    new TaintOutputStrategy().outputFindings(resultManager, 'report.sarif', Config, null)
    const sarifExists = fs.existsSync(sarifPath)
    if (expectSarif) {
      assert.strictEqual(sarifExists, true, `Expected SARIF report at ${sarifPath}`)
    }
    let sarifResults: SarifResultLike[] = []
    if (sarifExists) {
      const parsed = JSON.parse(fs.readFileSync(sarifPath, 'utf8')) as {
        runs?: Array<{ results?: SarifResultLike[] }>
      }
      sarifResults = parsed.runs?.[0]?.results ?? []
    }
    const parsedFileCount = Object.keys(analyzer.topScope?.context?.files ?? {}).length
    return {
      registeredIds: Object.keys(analyzer.checkerManager.registered_checkers),
      parsedFileCount,
      sarifResults,
      sarifExists,
    }
  } finally {
    Config.maindir = prevMainDir
    Config.maindirPrefix = prevMainDirPrefix
    Config.reportDir = prevReportDir
    Config.language = prevLanguage
    Config.analyzer = prevAnalyzer
    Config.ruleConfigFile = prevRuleConfigFile
    fs.rmSync(reportDir, { recursive: true, force: true })
    fs.rmSync(sourceDir, { recursive: true, force: true })
  }
}

function getFlowEndpoints(r: SarifResultLike): SarifFlowLoc[] {
  return r.codeFlows?.[0]?.threadFlows?.[0]?.locations ?? []
}

function matchesExpected(r: SarifResultLike, exp: ExpectedFinding): boolean {
  const line = r.locations?.[0]?.physicalLocation?.region?.startLine
  const col = r.locations?.[0]?.physicalLocation?.region?.startColumn
  const uri = r.locations?.[0]?.physicalLocation?.artifactLocation?.uri ?? ''
  const flow = getFlowEndpoints(r)
  const srcLine = flow[0]?.location?.physicalLocation?.region?.startLine
  if (typeof col !== 'number' || !Number.isInteger(col) || col <= 0) return false
  return (
    line === exp.line &&
    (exp.col === undefined || col === exp.col) &&
    uri.endsWith(exp.uriSuffix) &&
    r.sinkInfo?.sinkRule === exp.sinkRule &&
    JSON.stringify(r.sinkInfo?.sinkAttribute) === JSON.stringify([exp.cwe]) &&
    r.entrypoint?.functionName === exp.entrypointName &&
    (exp.sourceLine === undefined || srcLine === exp.sourceLine)
  )
}

function assertFindingsExact(actual: SarifResultLike[], expected: ExpectedFinding[]): void {
  const pool = [...actual]
  for (const exp of expected) {
    const idx = pool.findIndex((r) => matchesExpected(r, exp))
    if (idx < 0) {
      const summary = actual.map((r) => ({
        line: r.locations?.[0]?.physicalLocation?.region?.startLine,
        col: r.locations?.[0]?.physicalLocation?.region?.startColumn,
        srcLine: getFlowEndpoints(r)[0]?.location?.physicalLocation?.region?.startLine,
        rule: r.sinkInfo?.sinkRule,
        ep: r.entrypoint?.functionName,
      }))
      assert.fail(`Unmatched expected finding ${JSON.stringify(exp)}. Actual: ${JSON.stringify(summary, null, 2)}`)
    }
    const [matched] = pool.splice(idx, 1)
    const flow = getFlowEndpoints(matched)
    assert.ok(flow.length >= 2, `Expected SOURCE and SINK trace entries for line ${exp.line}`)
    const firstLoc = flow[0].location
    const lastLoc = flow[flow.length - 1].location
    assert.strictEqual(firstLoc?.message?.text, 'Step 0', `Expected Step 0 at line ${exp.line}`)
    assert.strictEqual(lastLoc?.message?.text, `Step ${flow.length - 1}`, `Expected final step tag at line ${exp.line}`)
    assert.ok((firstLoc?.physicalLocation?.artifactLocation?.uri ?? '').endsWith(exp.uriSuffix))
    assert.ok((lastLoc?.physicalLocation?.artifactLocation?.uri ?? '').endsWith(exp.uriSuffix))
    assert.strictEqual(lastLoc?.physicalLocation?.region?.startLine, exp.line)
  }
  if (pool.length > 0) {
    const extra = pool.map((r) => ({
      line: r.locations?.[0]?.physicalLocation?.region?.startLine,
      rule: r.sinkInfo?.sinkRule,
      ep: r.entrypoint?.functionName,
    }))
    assert.fail(`Unexpected extra findings: ${JSON.stringify(extra, null, 2)}`)
  }
}

describe('Python ReDoS checker (taint-flow-python-redos)', function () {
  this.timeout(60000)

  it('registers standalone pack without modifying taint-flow-python-default', () => {
    const packs = JSON.parse(
      fs.readFileSync(path.join(REPO_ROOT, 'resource/checker/checker-pack-config.json'), 'utf8')
    ) as Array<{ checkerPackId: string; checkerIds: string[] }>
    const redosPack = packs.find((p) => p.checkerPackId === 'taint-flow-python-redos')
    assert.ok(redosPack)
    assert.ok(redosPack.checkerIds.includes('taint_flow_python_redos'))
    const defaultPack = packs.find((p) => p.checkerPackId === 'taint-flow-python-default')
    assert.ok(defaultPack)
    assert.strictEqual(defaultPack.checkerIds.includes('taint_flow_python_redos'), false)
  })

  it('unit tests execution-aware regex backtracking analyzer, atomic boundaries, and budgets', () => {
    const evilCases: Array<[string, Parameters<typeof analyzeRegexPattern>[1]?]> = [
      ['(a+)+', { executionMode: 'fullmatch' }],
      ['(a+)+$'],
      ['^(a+)+!$', { executionMode: 'match' }],
      ['(a*)+$'],
      ['([a-z]+)*$'],
      ['(\\w+)+$'],
      ['(a+){2,}$'],
      ['(.*a){2,}$'],
      ['(aa|aa)+$'],
      ['(a|aa)+$'],
      ['(foo|foofoo)+$'],
      ['(ab|a|b)+$'],
      ['([a+]+)+$'],
      ['.*.*='],
      ['\\s+\\s+$'],
      ['(?=(a+)+$)', { executionMode: 'search' }],
      ['(?>((a+)+$))', { executionMode: 'search' }],
      [`(${ESCAPED_PLACEHOLDER}+)+$`],
      ['(a+)+', { dotAll: true, executionMode: 'fullmatch' }],
    ]
    for (const [pat, opts] of evilCases) {
      const r = analyzeRegexPattern(pat, opts)
      assert.strictEqual(r.status, 'evil', `Expected evil regex: ${pat} (${JSON.stringify(r)})`)
      assert.strictEqual(r.evil, true)
    }

    const safeCases: Array<[string, Parameters<typeof analyzeRegexPattern>[1]?]> = [
      ['(a+)+', { executionMode: 'search' }],
      ['(\\w+)*', { executionMode: 'match' }],
      ['\\s+\\s+', { executionMode: 'search' }],
      ['(?>((a+)+))x$', { executionMode: 'search' }],
      ['^[a-z0-9_]+$', { executionMode: 'fullmatch' }],
      ['(foo|bar)+$'],
      ['(foo|foobar)+$'],
      ['(ab|a)+$'],
      ['(ab|ac)+$'],
      ['(\\w|\\d)+$'],
      ['(a|a)+$'],
      ['(?i)(a|A)+$'],
      ['(?-i:(a|A))+$'],
      ['\\(a\\+\\)\\+$'],
      ['[a+]+$'],
      ['(a{1,2}){1,2}$'],
      ['([a-z]+,\\s*)+$'],
      ['^\\s+foo\\s+$'],
      ['(?>a+)+$'],
      ['(a++)+$'],
      ['(\\d{1,3}\\.){3}\\d{1,3}$'],
      ['\\x61\\u0061\\U00000061\\0\\012\\101'],
      ['[\\101]+$'],
      ['(?P<x>a)(?P=x)'],
    ]
    for (const [pat, opts] of safeCases) {
      const r = analyzeRegexPattern(pat, opts)
      assert.strictEqual(r.status, 'safe', `Expected safe regex: ${pat} (${JSON.stringify(r)})`)
      assert.strictEqual(r.evil, false)
    }

    const manyBranches = `(${Array.from({ length: 26 }, (_, i) => `k${i}x`).join('|')})+$`
    const inconclusiveCases = [
      '(abc',
      '[abc',
      'abc\\',
      '(?P<unclosed',
      'a{3,1}',
      '\\N{LATIN SMALL LETTER A}',
      '[\\N{LATIN SMALL LETTER A}]+$',
      'a'.repeat(5000),
      manyBranches,
    ]
    for (const pat of inconclusiveCases) {
      const r = analyzeRegexPattern(pat)
      assert.strictEqual(r.status, 'inconclusive', `Expected inconclusive regex: ${pat.slice(0, 24)}`)
      assert.strictEqual(r.evil, false)
    }
  })

  it('validates 1-based hasValidLoc coordinates, cyclic AST guards, and repeated initialization idempotence', () => {
    assert.strictEqual(
      PythonRedosChecker.hasValidLoc({
        loc: { sourcefile: 'a.py', start: { line: 1, column: 1 }, end: { line: 1, column: 5 } },
      }),
      true
    )
    assert.strictEqual(PythonRedosChecker.hasValidLoc({ loc: { sourcefile: 'a.py', start: { line: 1, column: 0 }, end: { line: 1, column: 5 } } }), false)
    assert.strictEqual(PythonRedosChecker.hasValidLoc({ loc: { sourcefile: '', start: { line: 1, column: 1 }, end: { line: 1, column: 5 } } }), false)
    assert.strictEqual(PythonRedosChecker.hasValidLoc({ loc: { sourcefile: 'a.py', start: { line: 0, column: 1 }, end: { line: 1, column: 5 } } }), false)
    assert.strictEqual(PythonRedosChecker.hasValidLoc({ loc: { sourcefile: 'a.py', start: { line: 2, column: 5 }, end: { line: 1, column: 5 } } }), false)
    assert.strictEqual(PythonRedosChecker.hasValidLoc({ loc: { sourcefile: 'a.py', start: { line: 1, column: 6 }, end: { line: 1, column: 5 } } }), false)

    const findings: unknown[] = []
    const rm = { newFinding: (f: unknown) => findings.push(f), findings }
    const checker = new PythonRedosChecker(rm)
    const loc = (line: number, sc: number, ec: number) => ({
      sourcefile: 'repeat.py',
      start: { line, column: sc },
      end: { line, column: ec },
    })
    const makeProj = (body: unknown[]) => ({
      topScope: { context: { files: { 'repeat.py': { astNode: { type: 'CompileUnit', body } } } } },
      symbolTable: { get: () => null },
    })
    const riskyBody = [
      {
        type: 'VariableDeclaration',
        id: { type: 'Identifier', name: 're' },
        init: { type: 'ImportExpression', imported: { type: 'Literal', value: 're' } },
        loc: loc(1, 1, 10),
      },
      {
        type: 'FunctionDefinition',
        id: { type: 'Identifier', name: 'v' },
        parameters: [{ id: { type: 'Identifier', name: 'request' }, loc: loc(2, 7, 14) }],
        body: [
          {
            type: 'ExpressionStatement',
            expression: {
              type: 'CallExpression',
              callee: {
                type: 'MemberAccess',
                object: { type: 'Identifier', name: 're', loc: loc(3, 5, 7) },
                property: { type: 'Identifier', name: 'search', loc: loc(3, 8, 14) },
              },
              arguments: [
                { type: 'Identifier', name: 'request', loc: loc(3, 15, 22) },
                { type: 'Literal', value: 'x', literalType: 'string', loc: loc(3, 24, 27) },
              ],
              loc: loc(3, 5, 28),
            },
            loc: loc(3, 5, 28),
          },
        ],
        loc: loc(2, 1, 28),
      },
    ]
    // Positive -> negative -> positive on same checker instance with identical filename/coordinates.
    findings.length = 0
    checker.triggerAtStartOfAnalyze(makeProj(riskyBody))
    assert.strictEqual(findings.length, 1)
    findings.length = 0
    checker.triggerAtStartOfAnalyze(makeProj([]))
    assert.strictEqual(findings.length, 0)
    findings.length = 0
    checker.triggerAtStartOfAnalyze(makeProj(riskyBody))
    assert.strictEqual(findings.length, 1)

    const cyclic: Record<string, any> = { type: 'IfStatement', test: { type: 'UnaryExpression', operator: '!' } }
    cyclic.test.argument = cyclic.test
    cyclic.consequent = [cyclic]
    findings.length = 0
    checker.triggerAtStartOfAnalyze(makeProj([cyclic]))
    assert.strictEqual(findings.length, 0)
  })

  it('detects dynamic injection, mutable allowlist alias matrix, regex.finditer slots, and empty spreads', async () => {
    const res = await scanDirectory(copyFixtureToTemp('dynamic_cases.py'), true)
    assert.strictEqual(res.parsedFileCount, 1)
    assert.ok(res.registeredIds.includes('taint_flow_python_redos'))
    assertFindingsExact(res.sarifResults, [
      { line: 23, sourceLine: 21, uriSuffix: 'dynamic_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'flask_dynamic_search' },
      { line: 28, sourceLine: 26, uriSuffix: 'dynamic_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'django_dynamic_compile' },
      { line: 33, sourceLine: 32, uriSuffix: 'dynamic_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'cli_dynamic_sub' },
      { line: 38, sourceLine: 37, uriSuffix: 'dynamic_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'argv_dynamic_regex' },
      { line: 43, sourceLine: 42, uriSuffix: 'dynamic_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'fastapi_alias_findall' },
      { line: 48, sourceLine: 46, uriSuffix: 'dynamic_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'imported_search_kwarg' },
      { line: 54, sourceLine: 51, uriSuffix: 'dynamic_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'partial_escape_concat' },
      { line: 60, sourceLine: 57, uriSuffix: 'dynamic_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'pattern_len_guard_still_unsafe' },
      { line: 67, sourceLine: 64, uriSuffix: 'dynamic_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'unverified_allowlist_still_unsafe' },
      { line: 75, sourceLine: 71, uriSuffix: 'dynamic_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'mutated_allowlist_unsafe' },
      { line: 83, sourceLine: 79, uriSuffix: 'dynamic_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'mutated_dict_allowlist_unsafe' },
      { line: 92, sourceLine: 87, uriSuffix: 'dynamic_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'allowlist_alias_matrix' },
      { line: 98, sourceLine: 87, uriSuffix: 'dynamic_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'allowlist_alias_matrix' },
      { line: 104, sourceLine: 87, uriSuffix: 'dynamic_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'allowlist_alias_matrix' },
      { line: 111, sourceLine: 87, uriSuffix: 'dynamic_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'allowlist_alias_matrix' },
      { line: 127, sourceLine: 124, uriSuffix: 'dynamic_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'regex_finditer_and_empty_spread' },
      { line: 128, sourceLine: 124, uriSuffix: 'dynamic_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'regex_finditer_and_empty_spread' },
      { line: 129, sourceLine: 124, uriSuffix: 'dynamic_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'regex_finditer_and_empty_spread' },
      { line: 130, sourceLine: 124, uriSuffix: 'dynamic_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'regex_finditer_and_empty_spread' },
      { line: 172, sourceLine: 162, uriSuffix: 'dynamic_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'branch_joined_collection_alias_matrix' },
      { line: 174, sourceLine: 162, uriSuffix: 'dynamic_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'branch_joined_collection_alias_matrix' },
      { line: 184, sourceLine: 162, uriSuffix: 'dynamic_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'branch_joined_collection_alias_matrix' },
      { line: 186, sourceLine: 162, uriSuffix: 'dynamic_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'branch_joined_collection_alias_matrix' },
      { line: 193, sourceLine: 162, uriSuffix: 'dynamic_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'branch_joined_collection_alias_matrix' },
      { line: 195, sourceLine: 162, uriSuffix: 'dynamic_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'branch_joined_collection_alias_matrix' },
      { line: 210, sourceLine: 208, uriSuffix: 'dynamic_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'literal_spread_cases' },
      { line: 211, sourceLine: 208, uriSuffix: 'dynamic_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'literal_spread_cases' },
      { line: 223, sourceLine: 214, uriSuffix: 'dynamic_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'partial_alias_trust_matrix' },
      { line: 232, sourceLine: 214, uriSuffix: 'dynamic_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'partial_alias_trust_matrix' },
      { line: 238, sourceLine: 214, uriSuffix: 'dynamic_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'partial_alias_trust_matrix' },
      { line: 246, sourceLine: 214, uriSuffix: 'dynamic_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'partial_alias_trust_matrix' },
      { line: 263, sourceLine: 255, uriSuffix: 'dynamic_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'sequential_alias_mutation' },
      { line: 277, sourceLine: 266, uriSuffix: 'dynamic_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'sequential_alias_mutation_ifelse' },
    ])
  })

  it('detects evil patterns, atomic boundaries, compile-time timeouts, and mixed compiled/dynamic candidates', async () => {
    const res = await scanDirectory(copyFixtureToTemp('evil_pattern_cases.py'), true)
    assert.strictEqual(res.parsedFileCount, 1)
    assertFindingsExact(res.sarifResults, [
      { line: 12, sourceLine: 4, uriSuffix: 'evil_pattern_cases.py', sinkRule: 'python.redos.evil_pattern', cwe: 'CWE-1333', entrypointName: 'run_evil_patterns' },
      { line: 16, sourceLine: 4, uriSuffix: 'evil_pattern_cases.py', sinkRule: 'python.redos.evil_pattern', cwe: 'CWE-1333', entrypointName: 'run_evil_patterns' },
      { line: 18, uriSuffix: 'evil_pattern_cases.py', sinkRule: 'python.redos.evil_pattern', cwe: 'CWE-1333', entrypointName: 'run_evil_patterns' },
      { line: 19, uriSuffix: 'evil_pattern_cases.py', sinkRule: 'python.redos.evil_pattern', cwe: 'CWE-1333', entrypointName: 'run_evil_patterns' },
      { line: 20, uriSuffix: 'evil_pattern_cases.py', sinkRule: 'python.redos.evil_pattern', cwe: 'CWE-1333', entrypointName: 'run_evil_patterns' },
      { line: 21, uriSuffix: 'evil_pattern_cases.py', sinkRule: 'python.redos.evil_pattern', cwe: 'CWE-1333', entrypointName: 'run_evil_patterns' },
      { line: 22, uriSuffix: 'evil_pattern_cases.py', sinkRule: 'python.redos.evil_pattern', cwe: 'CWE-1333', entrypointName: 'run_evil_patterns' },
      { line: 23, uriSuffix: 'evil_pattern_cases.py', sinkRule: 'python.redos.evil_pattern', cwe: 'CWE-1333', entrypointName: 'run_evil_patterns' },
      { line: 24, uriSuffix: 'evil_pattern_cases.py', sinkRule: 'python.redos.evil_pattern', cwe: 'CWE-1333', entrypointName: 'run_evil_patterns' },
      { line: 25, uriSuffix: 'evil_pattern_cases.py', sinkRule: 'python.redos.evil_pattern', cwe: 'CWE-1333', entrypointName: 'run_evil_patterns' },
      { line: 26, uriSuffix: 'evil_pattern_cases.py', sinkRule: 'python.redos.evil_pattern', cwe: 'CWE-1333', entrypointName: 'run_evil_patterns' },
      { line: 27, uriSuffix: 'evil_pattern_cases.py', sinkRule: 'python.redos.evil_pattern', cwe: 'CWE-1333', entrypointName: 'run_evil_patterns' },
      { line: 28, uriSuffix: 'evil_pattern_cases.py', sinkRule: 'python.redos.evil_pattern', cwe: 'CWE-1333', entrypointName: 'run_evil_patterns' },
      { line: 30, uriSuffix: 'evil_pattern_cases.py', sinkRule: 'python.redos.evil_pattern', cwe: 'CWE-1333', entrypointName: 'run_evil_patterns' },
      { line: 32, sourceLine: 7, uriSuffix: 'evil_pattern_cases.py', sinkRule: 'python.redos.evil_pattern', cwe: 'CWE-1333', entrypointName: 'run_evil_patterns' },
      { line: 40, uriSuffix: 'evil_pattern_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'mixed_candidate_matrix' },
      { line: 42, uriSuffix: 'evil_pattern_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'mixed_candidate_matrix' },
      { line: 44, uriSuffix: 'evil_pattern_cases.py', sinkRule: 'python.redos.evil_pattern', cwe: 'CWE-1333', entrypointName: 'mixed_candidate_matrix' },
      { line: 46, uriSuffix: 'evil_pattern_cases.py', sinkRule: 'python.redos.evil_pattern', cwe: 'CWE-1333', entrypointName: 'mixed_candidate_matrix' },
      { line: 48, uriSuffix: 'evil_pattern_cases.py', sinkRule: 'python.redos.evil_pattern', cwe: 'CWE-1333', entrypointName: 'mixed_candidate_matrix' },
      { line: 50, uriSuffix: 'evil_pattern_cases.py', sinkRule: 'python.redos.evil_pattern', cwe: 'CWE-1333', entrypointName: 'mixed_candidate_matrix' },
      { line: 56, sourceLine: 4, uriSuffix: 'evil_pattern_cases.py', sinkRule: 'python.redos.evil_pattern', cwe: 'CWE-1333', entrypointName: 'subject_len_guard_cases' },
      { line: 64, sourceLine: 4, uriSuffix: 'evil_pattern_cases.py', sinkRule: 'python.redos.evil_pattern', cwe: 'CWE-1333', entrypointName: 'shadowed_len_guard' },
      { line: 96, sourceLine: 4, uriSuffix: 'evil_pattern_cases.py', sinkRule: 'python.redos.evil_pattern', cwe: 'CWE-1333', entrypointName: 'forwarded_compile_and_pos_timeout' },
      { line: 100, sourceLine: 99, uriSuffix: 'evil_pattern_cases.py', sinkRule: 'python.redos.evil_pattern', cwe: 'CWE-1333', entrypointName: 'forwarded_compile_and_pos_timeout' },
      { line: 102, sourceLine: 6, uriSuffix: 'evil_pattern_cases.py', sinkRule: 'python.redos.evil_pattern', cwe: 'CWE-1333', entrypointName: 'forwarded_compile_and_pos_timeout' },
    ])
  })

  it('handles dead code, non-throwing try/finally, order-independent merging, aliases, shadowing, class scope, and Tornado', async () => {
    const res = await scanDirectory(copyFixtureToTemp('control_flow_and_shadow_cases.py'), true)
    assert.strictEqual(res.parsedFileCount, 1)
    assertFindingsExact(res.sarifResults, [
      { line: 29, uriSuffix: 'control_flow_and_shadow_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'guard_invalidated_by_reassign' },
      { line: 44, uriSuffix: 'control_flow_and_shadow_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'try_finally_risky_path' },
      { line: 60, uriSuffix: 'control_flow_and_shadow_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'chained_and_annotation' },
      { line: 67, uriSuffix: 'control_flow_and_shadow_cases.py', sinkRule: 'python.redos.evil_pattern', cwe: 'CWE-1333', entrypointName: 'persisted_escaped_template' },
      { line: 72, uriSuffix: 'control_flow_and_shadow_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'assigned_re_alias' },
      { line: 110, uriSuffix: 'control_flow_and_shadow_cases.py', sinkRule: 'python.redos.evil_pattern', cwe: 'CWE-1333', entrypointName: 'branch_merge_matrix' },
      { line: 116, uriSuffix: 'control_flow_and_shadow_cases.py', sinkRule: 'python.redos.evil_pattern', cwe: 'CWE-1333', entrypointName: 'branch_merge_matrix' },
      { line: 121, uriSuffix: 'control_flow_and_shadow_cases.py', sinkRule: 'python.redos.evil_pattern', cwe: 'CWE-1333', entrypointName: 'branch_merge_matrix' },
      { line: 131, uriSuffix: 'control_flow_and_shadow_cases.py', sinkRule: 'python.redos.evil_pattern', cwe: 'CWE-1333', entrypointName: 'branch_merge_matrix' },
      { line: 138, sourceLine: 137, uriSuffix: 'control_flow_and_shadow_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'method' },
      { line: 144, sourceLine: 143, uriSuffix: 'control_flow_and_shadow_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'get' },
      { line: 153, sourceLine: 147, uriSuffix: 'control_flow_and_shadow_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'indexed_store_except_indexerror' },
      { line: 163, sourceLine: 157, uriSuffix: 'control_flow_and_shadow_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'attr_store_except_attrerror' },
      { line: 173, sourceLine: 167, uriSuffix: 'control_flow_and_shadow_cases.py', sinkRule: 'python.redos.dynamic_pattern', cwe: 'CWE-1333', entrypointName: 'unpack_store_except_valueerror' },
    ])
  })

  it('reports two distinct calls on the same line with distinct start columns', async () => {
    const tmpDir = writeTempFiles({
      'same_line.py': 'import re\n\ndef view(request):\n    return (re.search(request.args.get("a"), "x"), re.search(request.args.get("b"), "y"))\n',
    })
    const res = await scanDirectory(tmpDir, true)
    assert.strictEqual(res.parsedFileCount, 1)
    assert.strictEqual(res.sarifResults.length, 2)
    const cols = res.sarifResults
      .map((r) => r.locations?.[0]?.physicalLocation?.region?.startColumn)
      .sort((a, b) => (a ?? 0) - (b ?? 0))
    assert.deepStrictEqual(cols, [13, 52], 'Expected exact positive start columns for same-line calls')
  })

  it('suppresses findings for module-level built-in shadowing and sibling re.py / re package shadowing', async () => {
    const builtinShadow = writeTempFiles({
      'mod_shadow.py': 'import re\n\ndef custom_input():\n    return "^ok$"\n\ninput = custom_input\n\ndef view():\n    return re.search(input(), "x")\n',
    })
    assert.strictEqual((await scanDirectory(builtinShadow, false)).sarifResults.length, 0)

    const fileShadow = writeTempFiles({
      're.py': 'def search(p, s):\n    return None\n',
      'app.py': 'import re\n\ndef view(request):\n    return re.search(request.args.get("p"), "x")\n',
    })
    assert.strictEqual((await scanDirectory(fileShadow, false)).sarifResults.length, 0)

    const pkgShadow = writeTempFiles({
      're/__init__.py': 'def search(p, s):\n    return None\n',
      'app.py': 'import re\n\ndef view(request):\n    return re.search(request.args.get("p"), "x")\n',
    })
    assert.strictEqual((await scanDirectory(pkgShadow, false)).sarifResults.length, 0)
  })
})
