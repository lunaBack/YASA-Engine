import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

const {
  extractOpenApiOperations,
  loadOpenApiSpecFile,
  parseOpenApiSpecContent,
  parseYamlSubset,
  resolveHandlerParamNames,
} = require('../../src/engine/analyzer/python/connexion/entrypoint-collector/openapi-spec-parser') as {
  extractOpenApiOperations: (doc: Record<string, unknown>) => Array<{
    httpMethod: string
    path: string
    operationId?: string
    controller?: string
    paramNames: string[]
    bodyParamName?: string
    hasRequestBody: boolean
    specVersion: string
  }>
  loadOpenApiSpecFile: (specRef: string, searchDirs: string[], rootDir: string) => Array<{ operationId?: string }> | null
  parseOpenApiSpecContent: (
    content: string,
    filePath: string
  ) => Array<{
    httpMethod: string
    path: string
    operationId?: string
    controller?: string
    paramNames: string[]
    bodyParamName?: string
    hasRequestBody: boolean
  }>
  parseYamlSubset: (raw: string) => Record<string, unknown> | null
  resolveHandlerParamNames: (rawName: string, pythonicParams: boolean) => string[]
}

const { findConnexionEntryPointAndSource, toStatementArray } =
  require('../../src/engine/analyzer/python/connexion/entrypoint-collector/connexion-entrypoint') as {
    findConnexionEntryPointAndSource: (
      files: Record<string, unknown>,
      baseDir: string
    ) => {
      connexionEntryPointArray: Array<{ filePath: string; functionName: string; funcReceiverType?: string }>
      connexionEntryPointSourceArray: Array<{ path: string; scopeFunc: string; attribute?: string; apiMode?: string }>
      connexionRoutes: string[]
    }
    toStatementArray: (node: unknown) => unknown[]
  }

const { isValidCoordSpan } = require('../../src/checker/taint/python/connexion-util') as {
  isValidCoordSpan: (sLine: unknown, sCol: unknown, eLine: unknown, eCol: unknown) => boolean
}

const ConnexionTaintChecker = require('../../src/checker/taint/python/connexion-taint-checker') as new (
  resultManager: unknown
) => {
  sourceScope: { value: Array<Record<string, unknown>> }
  triggerAtStartOfAnalyze: (analyzer: unknown) => void
}

const { parseSingleFile } = require('../../src/engine/parser/python/python-ast-builder') as {
  parseSingleFile: (code: string, options: { uastSDKPath: string }) => Record<string, unknown>
}

const { execute } = require('../../src/interface/starter') as {
  execute: (context: unknown, args: string[], printer: (...args: unknown[]) => void) => Promise<unknown>
}
const Config = require('../../src/config') as Record<string, unknown>

const REPO_ROOT = path.resolve(__dirname, '../..')
const UAST4PY_PATH = process.env.UAST4PY_PATH || path.join(REPO_ROOT, 'deps/uast4py/uast4py')
const CONNEXION_RULE_CONFIG = path.join(REPO_ROOT, 'resource/example-rule-config/rule_config_python_connexion.json')
const CONNEXION_FIXTURE_DIR = path.join(REPO_ROOT, 'test/python/fixtures/connexion')
const CHECKER_PACK_CONFIG = path.join(REPO_ROOT, 'resource/checker/checker-pack-config.json')
const CHECKER_CONFIG = path.join(REPO_ROOT, 'resource/checker/checker-config.json')

interface SarifLocationNode {
  location?: {
    physicalLocation?: {
      artifactLocation?: { uri?: string }
      region?: { startLine?: number; snippet?: { text?: string } }
    }
  }
}

interface SarifResult {
  entrypoint?: { functionName?: string }
  properties?: { sinkInfo?: { sinkRule?: string; sinkAttribute?: string[] | string } }
  sinkInfo?: { sinkRule?: string; sinkAttribute?: string[] | string }
  locations?: Array<{ physicalLocation?: { artifactLocation?: { uri?: string }; region?: { startLine?: number } } }>
  codeFlows?: Array<{ threadFlows?: Array<{ locations?: SarifLocationNode[] }> }>
}

interface ExpectedFinding {
  entrypoint: string
  uriSuffix: string
  startLine: number
  sourceLine: number
  sinkRule: string
  sinkAttribute: string
}

interface ExecutedEntrypointInfo {
  name: string
  findings: number
}

function assignSourceFile(node: unknown, sourcefile: string): void {
  if (!node || typeof node !== 'object') return
  if (Array.isArray(node)) {
    for (const item of node) assignSourceFile(item, sourcefile)
    return
  }
  const obj = node as Record<string, unknown>
  if (obj.loc && typeof obj.loc === 'object') {
    const loc = obj.loc as Record<string, unknown>
    if (loc.sourcefile) loc.sourcefile = sourcefile
  }
  for (const [k, v] of Object.entries(obj)) {
    if (k === 'loc' || k === 'parent') continue
    if (v && typeof v === 'object') assignSourceFile(v, sourcefile)
  }
}

function collectFromTempProject(
  files: Record<string, string>
): ReturnType<typeof findConnexionEntryPointAndSource> {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-cx-unit-'))
  try {
    const astMap: Record<string, unknown> = {}
    for (const [rel, content] of Object.entries(files)) {
      const abs = path.join(root, rel)
      fs.mkdirSync(path.dirname(abs), { recursive: true })
      fs.writeFileSync(abs, content, 'utf8')
      if (rel.endsWith('.py')) {
        const ast = parseSingleFile(content, { uastSDKPath: UAST4PY_PATH })
        assignSourceFile(ast, abs)
        astMap[abs] = ast
      }
    }
    return findConnexionEntryPointAndSource(astMap, root)
  } finally {
    fs.rmSync(root, { recursive: true, force: true })
  }
}

function parseExecutedEntrypoints(combinedOutput: string): ExecutedEntrypointInfo[] {
  const executed: ExecutedEntrypointInfo[] = []
  let currentName: string | null = null
  for (const line of combinedOutput.split(/\r?\n/)) {
    const startMatch = line.match(/Execute entrypoint \(\d+\/\d+\):\s*(\S+)/)
    if (startMatch) {
      currentName = startMatch[1]
      continue
    }
    const findingMatch = line.match(/Find\s+(\d+)\s+findings/)
    if (findingMatch && currentName) {
      executed.push({ name: currentName, findings: Number(findingMatch[1]) })
      currentName = null
    }
  }
  return executed
}

async function runConnexionPackOnDir(
  sourceDir: string
): Promise<{ results: SarifResult[]; executedEntrypoints: ExecutedEntrypointInfo[] }> {
  const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-connexion-report-'))
  const savedConfig = {
    ruleConfigFile: Config.ruleConfigFile,
    maindir: Config.maindir,
    maindirPrefix: Config.maindirPrefix,
    reportDir: Config.reportDir,
    language: Config.language,
    analyzer: Config.analyzer,
    checkerIds: Config.checkerIds,
    checkerPackIds: Config.checkerPackIds,
    uastSDKPath: Config.uastSDKPath,
  }
  const outputChunks: string[] = []
  const origLog = console.log
  const origInfo = console.info
  const origStdoutWrite = process.stdout.write.bind(process.stdout)
  const prevCwd = process.cwd()
  try {
    const capture = (...args: unknown[]) => {
      outputChunks.push(args.map((a) => String(a)).join(' '))
    }
    console.log = capture
    console.info = capture
    process.stdout.write = ((chunk: unknown, ...rest: unknown[]) => {
      outputChunks.push(String(chunk))
      const cb = rest.find((r) => typeof r === 'function') as (() => void) | undefined
      if (cb) cb()
      return true
    }) as typeof process.stdout.write
    process.chdir(REPO_ROOT)
    await execute(
      null,
      [
        sourceDir,
        '--ruleConfigFile',
        CONNEXION_RULE_CONFIG,
        '--report',
        reportDir,
        '--analyzer',
        'PythonAnalyzer',
        '--checkerPackIds',
        'taint-flow-python-connexion',
        '--uastSDKPath',
        UAST4PY_PATH,
      ],
      capture
    )
    const combinedOutput = outputChunks.join('\n')
    assert.ok(
      combinedOutput.includes('analyze done'),
      `Expected 'analyze done' in YASA output. Tail:\n${combinedOutput.slice(-800)}`
    )
    const executedEntrypoints = parseExecutedEntrypoints(combinedOutput)
    const sarifPath = path.join(reportDir, 'report.sarif')
    if (!fs.existsSync(sarifPath)) {
      const totalFindings = executedEntrypoints.reduce((sum, ep) => sum + ep.findings, 0)
      assert.strictEqual(totalFindings, 0, `Missing report.sarif while reported ${totalFindings} findings`)
      return { results: [], executedEntrypoints }
    }
    const raw = JSON.parse(fs.readFileSync(sarifPath, 'utf8')) as { runs?: Array<{ results?: SarifResult[] }> }
    assert.ok(Array.isArray(raw.runs) && raw.runs.length > 0 && Array.isArray(raw.runs[0].results))
    return { results: raw.runs[0].results ?? [], executedEntrypoints }
  } finally {
    process.chdir(prevCwd)
    console.log = origLog
    console.info = origInfo
    process.stdout.write = origStdoutWrite
    Object.assign(Config, savedConfig)
    fs.rmSync(reportDir, { recursive: true, force: true })
  }
}

function getSinkInfo(result: SarifResult): { sinkRule?: string; sinkAttribute?: string[] | string } {
  return result.sinkInfo ?? result.properties?.sinkInfo ?? {}
}

function hasSinkAttribute(sinkAttr: string[] | string | undefined, expected: string): boolean {
  if (typeof sinkAttr === 'string') return sinkAttr === expected
  if (Array.isArray(sinkAttr)) return sinkAttr.includes(expected)
  return false
}

function getFlowNodes(result: SarifResult): SarifLocationNode[] {
  return result.codeFlows?.[0]?.threadFlows?.[0]?.locations ?? []
}

function summarizeResults(results: SarifResult[]): string {
  return JSON.stringify(
    results.map((r) => {
      const sink = getSinkInfo(r)
      const flow = getFlowNodes(r)
      const firstLoc = flow[0]?.location?.physicalLocation
      const lastLoc = flow[flow.length - 1]?.location?.physicalLocation
      return {
        ep: r.entrypoint?.functionName,
        loc: r.locations?.[0]?.physicalLocation?.artifactLocation?.uri,
        line: r.locations?.[0]?.physicalLocation?.region?.startLine,
        sinkRule: sink.sinkRule,
        sinkAttr: sink.sinkAttribute,
        srcLine: firstLoc?.region?.startLine,
        dstLine: lastLoc?.region?.startLine,
        firstSnippet: firstLoc?.region?.snippet?.text,
        lastSnippet: lastLoc?.region?.snippet?.text,
      }
    }),
    null,
    2
  )
}

function matchesExpectedFinding(result: SarifResult, exp: ExpectedFinding): boolean {
  const sink = getSinkInfo(result)
  const loc = result.locations?.[0]?.physicalLocation
  const uri = (loc?.artifactLocation?.uri ?? '').replace(/\\/g, '/')
  if (result.entrypoint?.functionName !== exp.entrypoint) return false
  if (!uri.endsWith(exp.uriSuffix) || loc?.region?.startLine !== exp.startLine) return false
  if (sink.sinkRule !== exp.sinkRule || !hasSinkAttribute(sink.sinkAttribute, exp.sinkAttribute)) return false
  const flow = getFlowNodes(result)
  if (flow.length < 2) return false
  const firstLoc = flow[0]?.location?.physicalLocation
  const lastLoc = flow[flow.length - 1]?.location?.physicalLocation
  const firstSnippet = firstLoc?.region?.snippet?.text ?? ''
  const lastSnippet = lastLoc?.region?.snippet?.text ?? ''
  if (!firstSnippet.includes('SOURCE:') || !lastSnippet.includes('SINK:')) return false
  return firstLoc?.region?.startLine === exp.sourceLine && lastLoc?.region?.startLine === exp.startLine
}

function assertExactFindings(results: SarifResult[], expected: ExpectedFinding[]): void {
  const remaining = [...results]
  for (const exp of expected) {
    const idx = remaining.findIndex((r) => matchesExpectedFinding(r, exp))
    assert.ok(
      idx >= 0,
      `Missing expected finding ${JSON.stringify(exp)}.\nActual results:\n${summarizeResults(results)}`
    )
    remaining.splice(idx, 1)
  }
  assert.strictEqual(
    remaining.length,
    0,
    `Unexpected extra findings (${remaining.length}):\n${summarizeResults(remaining)}`
  )
  assert.strictEqual(results.length, expected.length, 'Total finding count mismatch')
}

describe('Connexion OpenAPI framework taint analysis', function () {
  this.timeout(120000)

  it('registers standalone checker pack without modifying default or inner packs', () => {
    const packConfig = JSON.parse(fs.readFileSync(CHECKER_PACK_CONFIG, 'utf8')) as Array<{
      checkerPackId: string
      checkerIds: string[]
    }>
    const checkerConfig = JSON.parse(fs.readFileSync(CHECKER_CONFIG, 'utf8')) as Array<{
      checkerId: string
      checkerPath: string
    }>
    const connexionPack = packConfig.find((p) => p.checkerPackId === 'taint-flow-python-connexion')
    assert.ok(connexionPack)
    assert.deepStrictEqual(connexionPack.checkerIds, ['taint_flow_python_connexion_input', 'callgraph', 'sanitizer'])

    const defaultPack = packConfig.find((p) => p.checkerPackId === 'taint-flow-python-default')
    const innerPack = packConfig.find((p) => p.checkerPackId === 'taint-flow-python-inner')
    assert.ok(defaultPack && !defaultPack.checkerIds.includes('taint_flow_python_connexion_input'))
    assert.ok(innerPack && !innerPack.checkerIds.includes('taint_flow_python_connexion_input'))

    const checkerEntry = checkerConfig.find((c) => c.checkerId === 'taint_flow_python_connexion_input')
    assert.strictEqual(checkerEntry?.checkerPath, 'checker/taint/python/connexion-taint-checker.ts')
    const ruleCfg = JSON.parse(fs.readFileSync(CONNEXION_RULE_CONFIG, 'utf8')) as Array<{ checkerIds: string[] }>
    assert.deepStrictEqual(ruleCfg[0].checkerIds, ['taint_flow_python_connexion_input'])
  })

  it('hardens YAML parser (indentless seq, block scalars, merge precedence, $ref cycle, over-budget, realpath containment)', () => {
    const yaml = [
      'openapi: 3.0.3 # comment',
      'x-base: &base',
      '  in: query',
      '  name: base_q',
      'x-extra: &extra',
      '  required: true',
      'paths:',
      '  "/items/{item_id}":',
      '    post:',
      '      x-openapi-router-controller: api.items',
      '      operationId: create_item',
      '      description: |',
      '        line 1',
      '        # preserved comment inside block scalar',
      '',
      '        line 2',
      '      parameters:',
      '      - <<: [*base, *extra]',
      '        name: override_q',
      '      - name: X-Trace-Id',
      '        in: header',
      '      - name: session_id',
      '        in: cookie',
      '      requestBody:',
      '        x-body-name: custom_body',
      '        content: {}',
      '      responses:',
      '        "200":',
      '          description: OK',
    ].join('\n')
    const doc = parseYamlSubset(yaml)
    assert.ok(doc)
    assert.strictEqual(Object.getPrototypeOf(doc), null)
    const ops = extractOpenApiOperations(doc)
    assert.strictEqual(ops.length, 1)
    assert.strictEqual(ops[0].controller, 'api.items')
    assert.strictEqual(ops[0].operationId, 'create_item')
    assert.strictEqual(ops[0].bodyParamName, 'custom_body')
    assert.ok(ops[0].paramNames.includes('item_id'))
    assert.ok(ops[0].paramNames.includes('override_q'))
    assert.ok(!ops[0].paramNames.includes('base_q'))
    assert.ok(!ops[0].paramNames.includes('X-Trace-Id'))
    assert.ok(!ops[0].paramNames.includes('session_id'))
    assert.ok(!ops[0].paramNames.includes('body'))
    assert.ok(ops[0].paramNames.includes('custom_body'))
    const pathsObj = doc.paths as Record<string, Record<string, Record<string, unknown>>>
    const desc = String(pathsObj['/items/{item_id}'].post.description)
    assert.ok(desc.includes('# preserved comment inside block scalar'))
    assert.ok(desc.includes('\n\nline 2'))

    assert.deepStrictEqual(resolveHandlerParamNames('jobName', false), ['jobName'])
    assert.deepStrictEqual(resolveHandlerParamNames('jobName', true), ['job_name'])
    assert.deepStrictEqual(resolveHandlerParamNames('job-name', false), ['jobname'])
    assert.deepStrictEqual(resolveHandlerParamNames('user.id', false), ['userid'])
    assert.deepStrictEqual(resolveHandlerParamNames('123name', false), ['name'])
    assert.deepStrictEqual(resolveHandlerParamNames('filter[cmd]', false), ['filter_cmd'])
    assert.deepStrictEqual(resolveHandlerParamNames('id', true), ['id_'])
    assert.deepStrictEqual(resolveHandlerParamNames('class', true), ['class_'])
    assert.deepStrictEqual(resolveHandlerParamNames('ascii', true), ['ascii_'])
    assert.deepStrictEqual(resolveHandlerParamNames('compile', true), ['compile_'])

    // Swagger 2 must reject path-item x-openapi-router-controller
    const sw2 = parseOpenApiSpecContent(
      JSON.stringify({
        swagger: '2.0',
        paths: {
          '/x': {
            'x-openapi-router-controller': 'wrong.ctrl',
            get: {
              operationId: 'a.b',
              parameters: [{ name: 'payload', in: 'body' }],
              responses: { '200': { description: 'OK' } },
            },
          },
        },
      }),
      'swagger.json'
    )
    assert.strictEqual(sw2[0].controller, undefined)
    assert.strictEqual(sw2[0].bodyParamName, 'payload')
    assert.ok(!sw2[0].paramNames.includes('body'))

    // Cyclic $ref must fail closed without hanging
    const cyclicOps = extractOpenApiOperations({
      openapi: '3.0.0',
      components: {
        parameters: {
          A: { $ref: '#/components/parameters/B' },
          B: { $ref: '#/components/parameters/A' },
        },
      },
      paths: {
        '/c': {
          get: {
            operationId: 'api.c',
            parameters: [{ $ref: '#/components/parameters/A' }],
            responses: { '200': { description: 'OK' } },
          },
        },
      },
    })
    assert.strictEqual(cyclicOps.length, 1)
    assert.deepStrictEqual(cyclicOps[0].paramNames, [])

    // Over-budget YAML must return null instead of silently truncating
    const overBudget = Array.from({ length: 50001 }, () => 'a: 1').join('\n')
    assert.strictEqual(parseYamlSubset(overBudget), null)

    // Safe sibling-parent traversal test (never touches shared os.tmpdir root)
    const uniqueParent = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-cx-safe-parent-'))
    const projectDir = path.join(uniqueParent, 'project')
    const outsideFile = path.join(uniqueParent, 'outside.yaml')
    try {
      fs.mkdirSync(projectDir, { recursive: true })
      fs.writeFileSync(outsideFile, 'paths:\n  /leak:\n    get:\n      operationId: a.b\n')
      assert.strictEqual(loadOpenApiSpecFile('../outside.yaml', [projectDir], projectDir), null)
    } finally {
      fs.rmSync(uniqueParent, { recursive: true, force: true })
    }
  })

  it('validates 1-based coordinate spans and cycle/depth guards in toStatementArray', () => {
    assert.strictEqual(isValidCoordSpan(1, 1, 1, 1), true)
    assert.strictEqual(isValidCoordSpan(1, 0, 1, 5), false)
    assert.strictEqual(isValidCoordSpan(0, 1, 1, 5), false)
    assert.strictEqual(isValidCoordSpan(5, 1, 3, 1), false)
    assert.strictEqual(isValidCoordSpan(Number.NaN, 1, 2, 1), false)

    const cyclic: Record<string, unknown> = { type: 'ScopedStatement' }
    cyclic.body = [cyclic]
    assert.deepStrictEqual(toStatementArray(cyclic), [])
  })

  it('enforces control-flow branch merges, loops, early-return, factories, subclass arrays, strict spec_dir, and non-concrete AbstractApp', function () {
    // Uncalled factory -> 0; post-return -> 0; recursive factory -> safe termination; AbstractApp -> 0; ConnexionRequest -> 0
    const negRes = collectFromTempProject({
      'app.py': [
        'from connexion.apps.abstract import AbstractApp',
        'from connexion.lifecycle import ConnexionRequest',
        'import connexion',
        'a = AbstractApp(__name__)',
        'a.add_api("spec.yaml")',
        'def uncalled():',
        '    app = connexion.FlaskApp(__name__)',
        '    app.add_api("spec.yaml")',
        '    return app',
        'def rec_factory():',
        '    return rec_factory()',
        'r = rec_factory()',
        'def early_exit():',
        '    app = connexion.FlaskApp(__name__)',
        '    return app',
        '    app.add_api("spec.yaml")',
        'e = early_exit()',
        'def h():',
        '    return ConnexionRequest',
      ].join('\n'),
      'spec.yaml': [
        'openapi: 3.0.0',
        'paths:',
        '  /h:',
        '    get:',
        '      operationId: app.h',
        '      responses:',
        '        "200":',
        '          description: OK',
      ].join('\n'),
    })
    assert.strictEqual(negRes.connexionEntryPointArray.length, 0)

    // Conditional init, both-branch fake replace, loop zero-iter, constructor resolver, subclass array
    const cfRes = collectFromTempProject({
      'app.py': [
        'import connexion',
        'from connexion.resolver import RelativeResolver',
        'class SubApp(connexion.FlaskApp):',
        '    pass',
        'if True:',
        '    app = SubApp(__name__, resolver=RelativeResolver(root_path="api"))',
        'else:',
        '    app = connexion.FlaskApp(__name__, resolver=RelativeResolver(root_path="api"))',
        'for _ in []:',
        '    app = object()',
        'app.add_api("spec.yaml")',
        'if True:',
        '    dead = connexion.FlaskApp(__name__)',
        '    dead = object()',
        'else:',
        '    dead = object()',
        'dead.add_api("dead.yaml")',
      ].join('\n'),
      'api.py': 'def ok(q):\n    return q\ndef dead(q):\n    return q\n',
      'spec.yaml': [
        'openapi: 3.0.0',
        'paths:',
        '  /ok:',
        '    get:',
        '      operationId: ok',
        '      parameters:',
        '        - name: q',
        '          in: query',
        '      responses:',
        '        "200":',
        '          description: OK',
      ].join('\n'),
      'dead.yaml': [
        'openapi: 3.0.0',
        'paths:',
        '  /dead:',
        '    get:',
        '      operationId: dead',
        '      responses:',
        '        "200":',
        '          description: OK',
      ].join('\n'),
    })
    assert.deepStrictEqual(
      cfRes.connexionEntryPointArray.map((e) => e.functionName),
      ['ok']
    )

    // Explicit specification_dir must NOT fall back to project root when missing inside spec dir
    const explicitDirRes = collectFromTempProject({
      'app.py': [
        'import connexion',
        'app = connexion.App(__name__, specification_dir="missing_specs/")',
        'app.add_api("spec.yaml")',
        'def h(q):',
        '    return q',
      ].join('\n'),
      'spec.yaml': [
        'openapi: 3.0.0',
        'paths:',
        '  /h:',
        '    get:',
        '      operationId: app.h',
        '      responses:',
        '        "200":',
        '          description: OK',
      ].join('\n'),
    })
    assert.strictEqual(explicitDirRes.connexionEntryPointArray.length, 0)

    // 6-case try/except/finally registration matrix + factory arg forwarding + unresolved spec_dir
    const tryMatrixRes = collectFromTempProject({
      'app.py': [
        'import connexion, os',
        'try:',
        '    a1 = connexion.FlaskApp(__name__)',
        '    raise ValueError("boom")',
        'except ValueError:',
        '    a1.add_api("spec_exc.yaml")',
        'try:',
        '    a2 = connexion.FlaskApp(__name__)',
        '    a2.add_api("spec_norm.yaml")',
        'finally:',
        '    a2.add_api("spec_fin.yaml")',
        'try:',
        '    x = 1',
        'except Exception:',
        '    dead = connexion.FlaskApp(__name__)',
        '    dead.add_api("spec_dead.yaml")',
        'def fin_on_return():',
        '    af = connexion.FlaskApp(__name__)',
        '    try:',
        '        return af',
        '    finally:',
        '        af.add_api("spec_ret_fin.yaml")',
        'def register_routes(target):',
        '    target.add_api("spec_fwd.yaml")',
        'def direct_return_factory():',
        '    return connexion.FlaskApp(__name__)',
        'r1 = fin_on_return()',
        'r2 = direct_return_factory()',
        'register_routes(r2)',
        'def get_dir():',
        '    return "specs"',
        'u1 = connexion.App(__name__, specification_dir=get_dir())',
        'u1.add_api("spec_unres1.yaml")',
        'u2 = connexion.App(__name__, specification_dir=os.path.join(__file__, get_dir()))',
        'u2.add_api("spec_unres2.yaml")',
        'def fn_exc(): pass',
        'def fn_norm(): pass',
        'def fn_fin(): pass',
        'def fn_dead(): pass',
        'def fn_ret_fin(): pass',
        'def fn_fwd(): pass',
        'def fn_unres1(): pass',
        'def fn_unres2(): pass',
      ].join('\n'),
      ...Object.fromEntries(
        ['exc', 'norm', 'fin', 'dead', 'ret_fin', 'fwd', 'unres1', 'unres2'].map((k) => [
          `spec_${k}.yaml`,
          [
            'openapi: 3.0.0',
            'paths:',
            `  /${k}:`,
            '    get:',
            `      operationId: app.fn_${k}`,
            '      responses:',
            '        "200":',
            '          description: OK',
          ].join('\n'),
        ])
      ),
    })
    assert.deepStrictEqual(
      tryMatrixRes.connexionEntryPointArray.map((e) => e.functionName).sort(),
      ['fn_exc', 'fn_fin', 'fn_fwd', 'fn_norm', 'fn_ret_fin']
    )

    // R4 matrix: nested try/if/except, conditional return + finally, no duplicate finalizer replay,
    // controller override replacement (decoy api/catalog/admin/books.py -> 0), root/{id} Resty paths,
    // strict dirname()/my_dirname(), multi-arg Path("apis", "v2"), and finally: return None override
    const r4Res = collectFromTempProject({
      'app.py': [
        'import connexion, os',
        'from pathlib import Path',
        'from connexion.resolver import MethodResolver, MethodViewResolver, RestyResolver',
        'def get_external_path(): return "/tmp"',
        'def my_dirname(p): return p',
        'try:',
        '    if True:',
        '        na = connexion.FlaskApp(__name__)',
        '        raise ValueError("x")',
        'except ValueError:',
        '    na.add_api("spec_nested_exc.yaml")',
        'def fin_cond_ret():',
        '    af = None',
        '    try:',
        '        if True:',
        '            af = connexion.FlaskApp(__name__)',
        '            return af',
        '    finally:',
        '        if af is not None:',
        '            af.add_api("spec_cond_fin.yaml")',
        'fin_cond_ret()',
        'def overridden_ret():',
        '    try:',
        '        return connexion.FlaskApp(__name__)',
        '    finally:',
        '        return None',
        'ov = overridden_ret()',
        'ov.add_api("spec_ov.yaml")',
        'd1 = connexion.App(__name__, specification_dir=os.path.dirname(get_external_path()))',
        'd1.add_api("spec_d1.yaml")',
        'd2 = connexion.App(__name__, specification_dir=my_dirname(__file__))',
        'd2.add_api("spec_d2.yaml")',
        'mp = connexion.App(__name__, specification_dir=Path("apis", "v2"))',
        'mp.add_api("spec_mp.yaml")',
        'ra = connexion.App(__name__)',
        'ra.add_api("spec_resty.yaml", resolver=RestyResolver("api.catalog"))',
        'ra.add_api("spec_mres.yaml", resolver=MethodResolver("views"))',
        'ra.add_api("spec_mvres.yaml", resolver=MethodViewResolver("views"))',
        'def fn_nested_exc(): pass',
        'def fn_cond_fin(): pass',
        'def fn_ov(): pass',
        'def fn_d1(): pass',
        'def fn_d2(): pass',
        'def fn_mp(): pass',
      ].join('\n'),
      'apis/v2/spec_mp.yaml': [
        'openapi: 3.0.0',
        'paths:',
        '  /mp:',
        '    get:',
        '      operationId: app.fn_mp',
        '      responses:',
        '        "200":',
        '          description: OK',
      ].join('\n'),
      'custom_ctrl.py': 'def search(): pass\n',
      'api/catalog.py': 'def get(id=None): pass\n',
      'views/__init__.py': [
        'class CatalogView:',
        '    def search(self): pass',
        '    def get(self): pass',
      ].join('\n'),
      'views/catalog.py': 'def search(): pass\ndef get(): pass\n',
      'spec_mres.yaml': [
        'openapi: 3.0.0',
        'paths:',
        '  /override-m:',
        '    get:',
        '      x-openapi-router-controller: views.catalog',
        '      responses:',
        '        "200":',
        '          description: OK',
      ].join('\n'),
      'spec_mvres.yaml': [
        'openapi: 3.0.0',
        'paths:',
        '  /override-mv:',
        '    get:',
        '      x-openapi-router-controller: views.catalog',
        '      responses:',
        '        "200":',
        '          description: OK',
      ].join('\n'),
      'api/catalog/admin/books.py': 'def search(): pass\n',
      'spec_resty.yaml': [
        'openapi: 3.0.0',
        'paths:',
        '  /admin/books:',
        '    get:',
        '      x-openapi-router-controller: custom_ctrl',
        '      responses:',
        '        "200":',
        '          description: OK',
        '  /:',
        '    get:',
        '      responses:',
        '        "200":',
        '          description: OK',
        '  /{id}:',
        '    get:',
        '      parameters:',
        '        - name: id',
        '          in: path',
        '          required: true',
        '          schema:',
        '            type: string',
        '      responses:',
        '        "200":',
        '          description: OK',
      ].join('\n'),
      ...Object.fromEntries(
        ['nested_exc', 'cond_fin', 'ov', 'd1', 'd2'].map((k) => [
          `spec_${k}.yaml`,
          [
            'openapi: 3.0.0',
            'paths:',
            `  /${k}:`,
            '    get:',
            `      operationId: app.fn_${k}`,
            '      responses:',
            '        "200":',
            '          description: OK',
          ].join('\n'),
        ])
      ),
    })
    assert.deepStrictEqual(
      r4Res.connexionEntryPointArray.map((e) => `${e.filePath}:${e.functionName}`).sort(),
      [
        'api/catalog.py:get',
        'app.py:fn_cond_fin',
        'app.py:fn_mp',
        'app.py:fn_nested_exc',
        'custom_ctrl.py:search',
        'views/__init__.py:get',
        'views/__init__.py:search',
      ]
    )
    assert.strictEqual(
      r4Res.connexionEntryPointArray.filter((e) => e.functionName === 'fn_cond_fin').length,
      1,
      'Expected finally replay not to duplicate registrations'
    )

    // R5 matrix: throwing if-cond/return, nested try forwarding, inner finally overwrite before outer except,
    // conditional return in except reaching same-level finally, isolated tryReturns (earlier return preserved),
    // try return A / finally return B (B only), conditional finalizer return, and unconditional finalizer raise
    const r5Res = collectFromTempProject({
      'app.py': [
        'import connexion',
        'def may_raise(): raise ValueError("x")',
        'try:',
        '    t_cond = connexion.FlaskApp(__name__)',
        '    if may_raise():',
        '        pass',
        'except ValueError:',
        '    t_cond.add_api("spec_tcond.yaml")',
        'def t_ret_raise():',
        '    try:',
        '        tr = connexion.FlaskApp(__name__)',
        '        return may_raise()',
        '    except ValueError:',
        '        tr.add_api("spec_tret.yaml")',
        't_ret_raise()',
        'try:',
        '    try:',
        '        nt = connexion.FlaskApp(__name__)',
        '        raise ValueError("inner")',
        '    finally:',
        '        nt = None',
        'except ValueError:',
        '    nt.add_api("spec_outer_dead.yaml")',
        'def exc_ret_fin():',
        '    ef = connexion.FlaskApp(__name__)',
        '    try:',
        '        raise ValueError("e")',
        '    except ValueError:',
        '        if True:',
        '            return ef',
        '    finally:',
        '        ef.add_api("spec_excfin.yaml")',
        'exc_ret_fin()',
        'def earlier_then_fin_none(c=True):',
        '    if c:',
        '        return connexion.FlaskApp(__name__)',
        '    try:',
        '        return None',
        '    finally:',
        '        return None',
        'e1 = earlier_then_fin_none()',
        'e1.add_api("spec_early_keep.yaml")',
        'def fin_override_b():',
        '    try:',
        '        return connexion.FlaskApp(__name__, specification_dir="dir_a")',
        '    finally:',
        '        return connexion.FlaskApp(__name__, specification_dir="dir_b")',
        'b_only = fin_override_b()',
        'b_only.add_api("spec_b.yaml")',
        'def fin_raise():',
        '    try:',
        '        return connexion.FlaskApp(__name__)',
        '    finally:',
        '        raise RuntimeError("abort")',
        'fr = fin_raise()',
        'fr.add_api("spec_fr_dead.yaml")',
        'unreach = None',
        'try:',
        '    try:',
        '        may_raise()',
        '        unreach = connexion.FlaskApp(__name__)',
        '    finally:',
        '        pass',
        'except ValueError:',
        '    unreach.add_api("spec_unreach.yaml")',
        'fin_raiser = connexion.FlaskApp(__name__)',
        'try:',
        '    try:',
        '        marker = 1',
        '    finally:',
        '        raise ValueError("finalizer")',
        'except ValueError:',
        '    fin_raiser.add_api("spec_fin_raiser.yaml")',
        'def nested_early_ret(cond=True):',
        '    nested_app = None',
        '    try:',
        '        try:',
        '            if cond:',
        '                nested_app = connexion.FlaskApp(__name__)',
        '                return',
        '        finally:',
        '            pass',
        '    finally:',
        '        if nested_app is not None:',
        '            nested_app.add_api("spec_nested_ret.yaml")',
        'nested_early_ret()',
        'def nested_ret_no_fin(cond=True):',
        '    n_app = None',
        '    try:',
        '        try:',
        '            if cond:',
        '                n_app = connexion.FlaskApp(__name__)',
        '                return',
        '        except ValueError:',
        '            pass',
        '    finally:',
        '        if n_app is not None:',
        '            n_app.add_api("spec_nested_ret_no_fin.yaml")',
        'nested_ret_no_fin()',
        'def nested_handler_ret_no_fin():',
        '    nh_app = None',
        '    try:',
        '        try:',
        '            may_raise()',
        '        except ValueError:',
        '            nh_app = connexion.FlaskApp(__name__)',
        '            return',
        '    finally:',
        '        if nh_app is not None:',
        '            nh_app.add_api("spec_nested_hret_no_fin.yaml")',
        'nested_handler_ret_no_fin()',
        'def fn_tcond(): pass',
        'def fn_tret(): pass',
        'def fn_outer_dead(): pass',
        'def fn_excfin(): pass',
        'def fn_early_keep(): pass',
        'def fn_b(): pass',
        'def fn_fr_dead(): pass',
        'def fn_unreach(): pass',
        'def fn_fin_raiser(): pass',
        'def fn_nested_ret(): pass',
        'def fn_nested_ret_no_fin(): pass',
        'def fn_nested_hret_no_fin(): pass',
      ].join('\n'),
      'dir_a/spec_b.yaml':
        'openapi: 3.0.0\npaths:\n  /a:\n    get:\n      operationId: app.fn_outer_dead\n      responses:\n        "200":\n          description: OK\n',
      'dir_b/spec_b.yaml':
        'openapi: 3.0.0\npaths:\n  /b:\n    get:\n      operationId: app.fn_b\n      responses:\n        "200":\n          description: OK\n',
      ...Object.fromEntries(
        [
          'tcond',
          'tret',
          'outer_dead',
          'excfin',
          'early_keep',
          'fr_dead',
          'unreach',
          'fin_raiser',
          'nested_ret',
          'nested_ret_no_fin',
          'nested_hret_no_fin',
        ].map(
          (k) => [
          `spec_${k}.yaml`,
          `openapi: 3.0.0\npaths:\n  /${k}:\n    get:\n      operationId: app.fn_${k}\n      responses:\n        "200":\n          description: OK\n`,
        ])
      ),
    })
    assert.deepStrictEqual(
      r5Res.connexionEntryPointArray.map((e) => e.functionName).sort(),
      [
        'fn_b',
        'fn_early_keep',
        'fn_excfin',
        'fn_fin_raiser',
        'fn_nested_hret_no_fin',
        'fn_nested_ret',
        'fn_nested_ret_no_fin',
        'fn_tcond',
        'fn_tret',
      ]
    )

    // P2-1: independent root-only RestyResolver regression (no /{id} path)
    const rootOnlyRes = collectFromTempProject({
      'app.py': [
        'import connexion',
        'from connexion.resolver import RestyResolver',
        'app = connexion.FlaskApp(__name__)',
        'app.add_api("root.yaml", resolver=RestyResolver("api.catalog"))',
      ].join('\n'),
      'api/__init__.py': '',
      'api/catalog.py': ['def get():', '    pass', 'def search():', '    pass'].join('\n'),
      'root.yaml': [
        'openapi: 3.0.0',
        'paths:',
        '  /:',
        '    get:',
        '      responses:',
        '        "200":',
        '          description: OK',
      ].join('\n'),
    })
    assert.deepStrictEqual(
      rootOnlyRes.connexionEntryPointArray.map((e) => `${e.filePath}:${e.functionName}`),
      ['api/catalog.py:get']
    )

    // Positive -> negative -> positive repeated triggerAtStartOfAnalyze on same checker instance
    const prevMaindir = Config.maindir
    const tmpMain = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-cx-reinit-'))
    Config.maindir = tmpMain
    try {
      const pyFile = path.join(tmpMain, 'app.py')
      const specFile = path.join(tmpMain, 'spec.yaml')
      const posSrc = [
        'import connexion',
        'app = connexion.FlaskApp(__name__)',
        'app.add_api("spec.yaml")',
        'def h(q):',
        '    return q',
      ].join('\n')
      const negSrc = ['class App:', '    pass', 'def h(q):', '    return q'].join('\n')
      fs.writeFileSync(
        specFile,
        'openapi: 3.0.0\npaths:\n  /h:\n    get:\n      operationId: app.h\n      parameters:\n        - name: q\n          in: query\n      responses:\n        "200":\n          description: OK\n',
        'utf8'
      )
      const checker = new ConnexionTaintChecker({})
      const runOnce = (src: string) => {
        fs.writeFileSync(pyFile, src, 'utf8')
        const ast = parseSingleFile(src, { uastSDKPath: UAST4PY_PATH })
        assignSourceFile(ast, pyFile)
        const fakeAnalyzer = {
          topScope: { context: { files: { [pyFile]: { astNode: ast } }, modules: null } },
          entryPoints: [],
        }
        checker.triggerAtStartOfAnalyze(fakeAnalyzer)
        return checker.sourceScope.value.length
      }
      checker.sourceScope = {
        value: [{ path: 'stale', attribute: 'connexion_param', kind: 'PYTHON_INPUT', scopeFunc: 'x', scopeFile: 'a.py' }],
      }
      const pos1 = runOnce(posSrc)
      assert.ok(pos1 >= 1)
      const neg = runOnce(negSrc)
      assert.strictEqual(neg, 0)
      const pos2 = runOnce(posSrc)
      assert.strictEqual(pos2, pos1)
    } finally {
      Config.maindir = prevMaindir
      fs.rmSync(tmpMain, { recursive: true, force: true })
    }
  })

  it('detects taint flows from YAML OpenAPI 3.0 path, query, requestBody, x-body-name, and request.headers/cookies (NOT header/cookie kwargs)', async () => {
    const dir = path.join(CONNEXION_FIXTURE_DIR, 'yaml_openapi3')
    const { results, executedEntrypoints } = await runConnexionPackOnDir(dir)
    assert.deepStrictEqual(
      executedEntrypoints.map((ep) => ep.name).sort(),
      ['api/users.create_custom', 'api/users.create_user', 'api/users.get_user', 'api/users.search_users']
    )
    assertExactFindings(results, [
      {
        entrypoint: 'get_user',
        uriSuffix: 'api/users.py',
        startLine: 15,
        sourceLine: 14,
        sinkRule: 'cursor.execute',
        sinkAttribute: 'PythonSqlInjection',
      },
      {
        entrypoint: 'search_users',
        uriSuffix: 'api/users.py',
        startLine: 24,
        sourceLine: 23,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'search_users',
        uriSuffix: 'api/users.py',
        startLine: 31,
        sourceLine: 30,
        sinkRule: 'subprocess.run',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'search_users',
        uriSuffix: 'api/users.py',
        startLine: 33,
        sourceLine: 32,
        sinkRule: 'open',
        sinkAttribute: 'PythonPathTraversal',
      },
      {
        entrypoint: 'create_user',
        uriSuffix: 'api/users.py',
        startLine: 37,
        sourceLine: 36,
        sinkRule: 'eval',
        sinkAttribute: 'PythonCodeExec',
      },
      {
        entrypoint: 'create_custom',
        uriSuffix: 'api/users.py',
        startLine: 41,
        sourceLine: 40,
        sinkRule: 'eval',
        sinkAttribute: 'PythonCodeExec',
      },
    ])
  })

  it('detects taint flows from JSON Swagger 2.0 using operation-level x-swagger-router-controller and named body param', async () => {
    const dir = path.join(CONNEXION_FIXTURE_DIR, 'json_swagger2')
    const { results, executedEntrypoints } = await runConnexionPackOnDir(dir)
    assert.deepStrictEqual(
      executedEntrypoints.map((ep) => ep.name).sort(),
      ['controllers/orders.create_order', 'controllers/orders.list_orders']
    )
    assertExactFindings(results, [
      {
        entrypoint: 'list_orders',
        uriSuffix: 'controllers/orders.py',
        startLine: 13,
        sourceLine: 12,
        sinkRule: 'cursor.execute',
        sinkAttribute: 'PythonSqlInjection',
      },
      {
        entrypoint: 'create_order',
        uriSuffix: 'controllers/orders.py',
        startLine: 17,
        sourceLine: 16,
        sinkRule: 'os.popen',
        sinkAttribute: 'PythonCommandInjection',
      },
    ])
  })

  it('detects taint flows through AsyncApp handlers using aliased json(), get_body(), and query_params', async () => {
    const dir = path.join(CONNEXION_FIXTURE_DIR, 'async_app')
    const { results, executedEntrypoints } = await runConnexionPackOnDir(dir)
    assert.deepStrictEqual(
      executedEntrypoints.map((ep) => ep.name).sort(),
      ['api/async_handlers.read_raw_body', 'api/async_handlers.run_task']
    )
    assertExactFindings(results, [
      {
        entrypoint: 'run_task',
        uriSuffix: 'api/async_handlers.py',
        startLine: 8,
        sourceLine: 7,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'run_task',
        uriSuffix: 'api/async_handlers.py',
        startLine: 10,
        sourceLine: 9,
        sinkRule: 'subprocess.check_output',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'read_raw_body',
        uriSuffix: 'api/async_handlers.py',
        startLine: 16,
        sourceLine: 15,
        sinkRule: 'open',
        sinkAttribute: 'PythonPathTraversal',
      },
    ])
  })

  it('detects taint flows through AioHttpApp OpenAPI params and rejects Connexion 3 query_params on AioHttpApp', async () => {
    const dir = path.join(CONNEXION_FIXTURE_DIR, 'aiohttp_app')
    const { results, executedEntrypoints } = await runConnexionPackOnDir(dir)
    assert.deepStrictEqual(
      executedEntrypoints.map((ep) => ep.name).sort(),
      ['app.aiohttp_handler', 'app.aiohttp_query_params_neg']
    )
    assertExactFindings(results, [
      {
        entrypoint: 'aiohttp_handler',
        uriSuffix: 'app.py',
        startLine: 9,
        sourceLine: 8,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
    ])
  })

  it('supports Connexion 3.1 FlaskApp reading connexion.request.query_params', async () => {
    const dir = path.join(CONNEXION_FIXTURE_DIR, 'flask_v3_request')
    const { results, executedEntrypoints } = await runConnexionPackOnDir(dir)
    assert.deepStrictEqual(
      executedEntrypoints.map((ep) => ep.name),
      ['app.flask_v3_query']
    )
    assertExactFindings(results, [
      {
        entrypoint: 'flask_v3_query',
        uriSuffix: 'app.py',
        startLine: 11,
        sourceLine: 10,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
    ])
  })

  it('enforces exact Connexion sanitized() and pythonic() parameter normalization rules', async () => {
    const dir = path.join(CONNEXION_FIXTURE_DIR, 'param_normalization')
    const { results, executedEntrypoints } = await runConnexionPackOnDir(dir)
    assert.deepStrictEqual(
      executedEntrypoints.map((ep) => ep.name).sort(),
      ['app.pythonic_handler', 'app.sanitized_handler']
    )
    assertExactFindings(results, [
      {
        entrypoint: 'sanitized_handler',
        uriSuffix: 'app.py',
        startLine: 10,
        sourceLine: 9,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'sanitized_handler',
        uriSuffix: 'app.py',
        startLine: 11,
        sourceLine: 9,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'sanitized_handler',
        uriSuffix: 'app.py',
        startLine: 12,
        sourceLine: 9,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'sanitized_handler',
        uriSuffix: 'app.py',
        startLine: 13,
        sourceLine: 9,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'pythonic_handler',
        uriSuffix: 'app.py',
        startLine: 19,
        sourceLine: 18,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'pythonic_handler',
        uriSuffix: 'app.py',
        startLine: 20,
        sourceLine: 18,
        sinkRule: 'eval',
        sinkAttribute: 'PythonCodeExec',
      },
    ])
  })

  it('supports nested camelized MethodViewResolver, MethodResolver collection GET, and 3-segment explicit operationId', async () => {
    const dir = path.join(CONNEXION_FIXTURE_DIR, 'method_resolver_nested')
    const { results, executedEntrypoints } = await runConnexionPackOnDir(dir)
    assert.deepStrictEqual(
      executedEntrypoints.map((ep) => ep.name).sort(),
      ['handlers/explicit_mod.custom_fn', 'mviews/admin.list_all', 'views/admin.get']
    )
    assertExactFindings(results, [
      {
        entrypoint: 'get',
        uriSuffix: 'views/admin.py',
        startLine: 14,
        sourceLine: 13,
        sinkRule: 'eval',
        sinkAttribute: 'PythonCodeExec',
      },
      {
        entrypoint: 'list_all',
        uriSuffix: 'mviews/admin.py',
        startLine: 6,
        sourceLine: 5,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'custom_fn',
        uriSuffix: 'handlers/explicit_mod.py',
        startLine: 5,
        sourceLine: 4,
        sinkRule: 'subprocess.run',
        sinkAttribute: 'PythonCommandInjection',
      },
    ])
  })

  it('enforces may-reachability proxy alias provenance across mixed if, try/except, and finally blocks', async () => {
    const dir = path.join(CONNEXION_FIXTURE_DIR, 'may_reach_matrix')
    const { results, executedEntrypoints } = await runConnexionPackOnDir(dir)
    assert.deepStrictEqual(
      executedEntrypoints.map((ep) => ep.name).sort(),
      [
        'app.bare_return_no_except_leak',
        'app.both_safe',
        'app.catchall_clears_fin_raise',
        'app.catchall_clears_fin_return',
        'app.catchall_sets_fin_raise',
        'app.conditional_return_proxy',
        'app.det_if_else_matched_raise',
        'app.det_if_matched_raise',
        'app.exceptional_proxy',
        'app.handler_return_proxy',
        'app.if_bool_cond_no_throw',
        'app.if_call_is_none_throw',
        'app.if_det_cond_no_throw',
        'app.if_div_zero_cond',
        'app.if_else_then_proxy',
        'app.if_is_none_decoy',
        'app.if_is_not_none_decoy',
        'app.if_mod_zero_cond',
        'app.if_no_else_proxy',
        'app.if_then_else_proxy',
        'app.if_throw_cond',
        'app.if_throw_cond_compound',
        'app.inner_fin_call_raise',
        'app.inner_fin_raise',
        'app.inner_fin_return',
        'app.mixed_nested_if_call',
        'app.mixed_nested_if_raise',
        'app.mixed_nested_try_raise',
        'app.nested_handler_reraise_proxy',
        'app.nested_raise_call_arg',
        'app.nested_reraise_safe_finally',
        'app.nested_try_if_except',
        'app.raise_div_zero_arg',
        'app.raise_local_arg_cleared',
        'app.return_call_leaks_to_outer_except',
        'app.return_none_no_except_leak',
        'app.try_alias_except',
        'app.try_finally_alias',
        'app.try_finally_branch_alias',
        'app.try_finally_safe_overwrite',
        'app.typed_match_clears_alias',
        'app.typed_mismatch_no_as',
        'app.typed_mismatch_with_as',
      ]
    )
    assertExactFindings(results, [
      {
        entrypoint: 'if_then_else_proxy',
        uriSuffix: 'app.py',
        startLine: 22,
        sourceLine: 22,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'if_else_then_proxy',
        uriSuffix: 'app.py',
        startLine: 30,
        sourceLine: 30,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'if_no_else_proxy',
        uriSuffix: 'app.py',
        startLine: 37,
        sourceLine: 37,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'try_alias_except',
        uriSuffix: 'app.py',
        startLine: 54,
        sourceLine: 54,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'try_finally_alias',
        uriSuffix: 'app.py',
        startLine: 63,
        sourceLine: 63,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'nested_try_if_except',
        uriSuffix: 'app.py',
        startLine: 81,
        sourceLine: 81,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'try_finally_branch_alias',
        uriSuffix: 'app.py',
        startLine: 93,
        sourceLine: 93,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'exceptional_proxy',
        uriSuffix: 'app.py',
        startLine: 102,
        sourceLine: 102,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'conditional_return_proxy',
        uriSuffix: 'app.py',
        startLine: 112,
        sourceLine: 112,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'handler_return_proxy',
        uriSuffix: 'app.py',
        startLine: 123,
        sourceLine: 123,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'nested_handler_reraise_proxy',
        uriSuffix: 'app.py',
        startLine: 135,
        sourceLine: 135,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'return_call_leaks_to_outer_except',
        uriSuffix: 'app.py',
        startLine: 171,
        sourceLine: 171,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'if_throw_cond',
        uriSuffix: 'app.py',
        startLine: 196,
        sourceLine: 196,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'if_throw_cond_compound',
        uriSuffix: 'app.py',
        startLine: 206,
        sourceLine: 206,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'inner_fin_raise',
        uriSuffix: 'app.py',
        startLine: 229,
        sourceLine: 229,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'inner_fin_call_raise',
        uriSuffix: 'app.py',
        startLine: 241,
        sourceLine: 241,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'inner_fin_return',
        uriSuffix: 'app.py',
        startLine: 253,
        sourceLine: 253,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'if_div_zero_cond',
        uriSuffix: 'app.py',
        startLine: 264,
        sourceLine: 264,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'if_mod_zero_cond',
        uriSuffix: 'app.py',
        startLine: 275,
        sourceLine: 275,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'catchall_sets_fin_raise',
        uriSuffix: 'app.py',
        startLine: 315,
        sourceLine: 315,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'typed_mismatch_no_as',
        uriSuffix: 'app.py',
        startLine: 342,
        sourceLine: 342,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'typed_mismatch_with_as',
        uriSuffix: 'app.py',
        startLine: 354,
        sourceLine: 354,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'if_call_is_none_throw',
        uriSuffix: 'app.py',
        startLine: 401,
        sourceLine: 401,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'mixed_nested_if_raise',
        uriSuffix: 'app.py',
        startLine: 416,
        sourceLine: 416,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'mixed_nested_if_call',
        uriSuffix: 'app.py',
        startLine: 436,
        sourceLine: 436,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'mixed_nested_try_raise',
        uriSuffix: 'app.py',
        startLine: 452,
        sourceLine: 452,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'nested_raise_call_arg',
        uriSuffix: 'app.py',
        startLine: 499,
        sourceLine: 499,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'raise_div_zero_arg',
        uriSuffix: 'app.py',
        startLine: 512,
        sourceLine: 512,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
    ])
  })

  it('resolves operations strictly via RelativeResolver(root_path=...) ignoring decoy root module', async () => {
    const dir = path.join(CONNEXION_FIXTURE_DIR, 'relative_resolver')
    const { results, executedEntrypoints } = await runConnexionPackOnDir(dir)
    assert.deepStrictEqual(
      executedEntrypoints.map((ep) => ep.name),
      ['api/handlers.run_job']
    )
    assertExactFindings(results, [
      {
        entrypoint: 'run_job',
        uriSuffix: 'api/handlers.py',
        startLine: 5,
        sourceLine: 4,
        sinkRule: 'subprocess.run',
        sinkAttribute: 'PythonCommandInjection',
      },
    ])
  })

  it('supports inline dict OpenAPI specs with pythonic_params=True', async () => {
    const dir = path.join(CONNEXION_FIXTURE_DIR, 'inline_dict_spec')
    const { results, executedEntrypoints } = await runConnexionPackOnDir(dir)
    assert.deepStrictEqual(
      executedEntrypoints.map((ep) => ep.name),
      ['app.inline_cmd']
    )
    assertExactFindings(results, [
      {
        entrypoint: 'inline_cmd',
        uriSuffix: 'app.py',
        startLine: 26,
        sourceLine: 25,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
    ])
  })

  it('supports direct add_url_rule and @app.app.route bindings on FlaskApp', async () => {
    const dir = path.join(CONNEXION_FIXTURE_DIR, 'direct_flask_routes')
    const { results, executedEntrypoints } = await runConnexionPackOnDir(dir)
    assert.deepStrictEqual(
      executedEntrypoints.map((ep) => ep.name).sort(),
      ['app.exec_cmd', 'app.get_file']
    )
    assertExactFindings(results, [
      {
        entrypoint: 'get_file',
        uriSuffix: 'app.py',
        startLine: 9,
        sourceLine: 8,
        sinkRule: 'open',
        sinkAttribute: 'PythonPathTraversal',
      },
      {
        entrypoint: 'exec_cmd',
        uriSuffix: 'app.py',
        startLine: 17,
        sourceLine: 16,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
    ])
  })

  it('supports RestyResolver (nested segments + collection_endpoint_name) and MethodViewResolver (views.BooksView.get) ignoring decoy views.books', async () => {
    const dir = path.join(CONNEXION_FIXTURE_DIR, 'class_method_view')
    const { results, executedEntrypoints } = await runConnexionPackOnDir(dir)
    assert.deepStrictEqual(
      executedEntrypoints.map((ep) => ep.name).sort(),
      ['api/admin/items.get', 'api/admin/items.list_items', 'views/__init__.get']
    )
    assertExactFindings(results, [
      {
        entrypoint: 'list_items',
        uriSuffix: 'api/admin/items.py',
        startLine: 13,
        sourceLine: 12,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'get',
        uriSuffix: 'api/admin/items.py',
        startLine: 17,
        sourceLine: 16,
        sinkRule: 'cursor.execute',
        sinkAttribute: 'PythonSqlInjection',
      },
      {
        entrypoint: 'get',
        uriSuffix: 'views/__init__.py',
        startLine: 14,
        sourceLine: 13,
        sinkRule: 'eval',
        sinkAttribute: 'PythonCodeExec',
      },
    ])
  })

  it('tracks called factories and ignores uncalled factories', async () => {
    const dir = path.join(CONNEXION_FIXTURE_DIR, 'factory_app')
    const { results, executedEntrypoints } = await runConnexionPackOnDir(dir)
    assert.deepStrictEqual(
      executedEntrypoints.map((ep) => ep.name),
      ['app.factory_eval']
    )
    assertExactFindings(results, [
      {
        entrypoint: 'factory_eval',
        uriSuffix: 'app.py',
        startLine: 18,
        sourceLine: 17,
        sinkRule: 'eval',
        sinkAttribute: 'PythonCodeExec',
      },
    ])
  })

  it('handles handler-local proxy reimports, RHS-before-LHS aliasing, shadow-then-reimport, and branch alias merge', async () => {
    const dir = path.join(CONNEXION_FIXTURE_DIR, 'handler_local_proxy')
    const { results, executedEntrypoints } = await runConnexionPackOnDir(dir)
    assert.deepStrictEqual(
      executedEntrypoints.map((ep) => ep.name).sort(),
      ['app.alias_then_shadow', 'app.branch_alias_merge', 'app.local_reimport_handler', 'app.shadow_then_reimport']
    )
    assertExactFindings(results, [
      {
        entrypoint: 'local_reimport_handler',
        uriSuffix: 'app.py',
        startLine: 10,
        sourceLine: 10,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'alias_then_shadow',
        uriSuffix: 'app.py',
        startLine: 17,
        sourceLine: 17,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'shadow_then_reimport',
        uriSuffix: 'app.py',
        startLine: 25,
        sourceLine: 25,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
      {
        entrypoint: 'branch_alias_merge',
        uriSuffix: 'app.py',
        startLine: 33,
        sourceLine: 33,
        sinkRule: 'os.system',
        sinkAttribute: 'PythonCommandInjection',
      },
    ])
  })

  it('reports zero entrypoints and findings for non-Connexion App classes', async () => {
    const dir = path.join(CONNEXION_FIXTURE_DIR, 'negative_non_connexion')
    const { results, executedEntrypoints } = await runConnexionPackOnDir(dir)
    assert.strictEqual(executedEntrypoints.length, 0)
    assert.strictEqual(results.length, 0)
  })

  it('reports zero entrypoints and findings when local connexion.py shadows the package', async () => {
    const dir = path.join(CONNEXION_FIXTURE_DIR, 'negative_shadow_pkg')
    const { results, executedEntrypoints } = await runConnexionPackOnDir(dir)
    assert.strictEqual(executedEntrypoints.length, 0)
    assert.strictEqual(results.length, 0)
  })

  it('reports zero findings for shadowed request, bare annotation, chained safe assign, unmounted helper, and missing opId', async () => {
    const dir = path.join(CONNEXION_FIXTURE_DIR, 'negative_scope_and_missing')
    const { results, executedEntrypoints } = await runConnexionPackOnDir(dir)
    assert.deepStrictEqual(
      executedEntrypoints.map((ep) => ep.name).sort(),
      ['app.constant_only', 'app.reassigned_request', 'app.shadowed_param_request']
    )
    assert.strictEqual(results.length, 0, `Expected 0 findings, got:\n${summarizeResults(results)}`)
  })
})
