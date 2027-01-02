import { describe, it, beforeEach, afterEach } from 'mocha'
import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'

const Config = require('../../src/config')
const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler')
const JsAnalyzer = require('../../src/engine/analyzer/javascript/common/js-analyzer')
const Parser = require('../../src/engine/parser/parser')
const OutputStrategyAutoRegister = require('../../src/engine/analyzer/common/output-strategy-auto-register')
const TaintOutputStrategy = require('../../src/checker/common/output/taint-output-strategy')
const ExpressTaintChecker = require('../../src/checker/taint/js/express/express-taint-checker')
const SailsTaintChecker = require('../../src/checker/taint/js/sails/sails-taint-checker')

const {
  CHECKER_ID_SAILS,
  TAINT_TAG_NAME_SAILS,
  SAILS_CORE_REQ_SOURCE_PREFIXES,
  SAILS_MIDDLEWARE_REQ_SOURCE_PREFIXES,
  collectSailsHandlerBindings,
  parseSailsStringRouteTarget,
  normalizeControllerName,
  normalizeActionIdentity,
  extractStandaloneActionPath,
  isSailsRouteAddressKey,
  extractAccessChain,
  isArrowFunctionFromSource,
} = SailsTaintChecker

const RULE_CONFIG_JS = path.resolve(__dirname, '../../resource/example-rule-config/rule_config_js.json')
const CHECKER_CONFIG = path.resolve(__dirname, '../../resource/checker/checker-config.json')
const CHECKER_PACK_CONFIG = path.resolve(__dirname, '../../resource/checker/checker-pack-config.json')
const SAILS_FIXTURE_DIR = path.resolve(__dirname, './fixtures/sails')

interface SavedConfig {
  analyzer: unknown
  language: unknown
  entryPointMode: unknown
  ruleConfigFile: unknown
  maindirPrefix: unknown
  checkerIds: unknown
  checkerPackIds: unknown
  reportDir: unknown
  preprocessReady: boolean
}

interface ExpectedSarifItem {
  src: number
  sink: number
  rule: string
  attr: string[]
  uriSuffix: string
}

let savedConfig: SavedConfig

function saveConfig(): SavedConfig {
  return {
    analyzer: Config.analyzer,
    language: Config.language,
    entryPointMode: Config.entryPointMode,
    ruleConfigFile: Config.ruleConfigFile,
    maindirPrefix: Config.maindirPrefix,
    checkerIds: Config.checkerIds,
    checkerPackIds: Config.checkerPackIds,
    reportDir: Config.reportDir,
    preprocessReady: BasicRuleHandler.getPreprocessReady(),
  }
}

function restoreConfig(prev: SavedConfig): void {
  Config.analyzer = prev.analyzer
  Config.language = prev.language
  Config.entryPointMode = prev.entryPointMode
  Config.ruleConfigFile = prev.ruleConfigFile
  Config.maindirPrefix = prev.maindirPrefix
  Config.checkerIds = prev.checkerIds
  Config.checkerPackIds = prev.checkerPackIds
  Config.reportDir = prev.reportDir
  BasicRuleHandler.setPreprocessReady(prev.preprocessReady)
  if (typeof prev.ruleConfigFile === 'string' && prev.ruleConfigFile !== '') {
    BasicRuleHandler.initRules()
  }
}

function parseCode(code: string, filename = '/tmp/sails-unit/app.js'): any {
  const cache = new Map<string, string[]>()
  cache.set(filename, code.split(/\n/))
  return Parser.parseSingleFile(filename, { language: 'javascript', sourcefile: filename }, cache)
}

async function runAnalysisOnDir(
  targetDir: string,
  options?: {
    checkerIds?: string[]
    checkerPackIds?: string[]
    ruleConfigFile?: string
    entryPointMode?: string
    reportDir?: string
  }
): Promise<{
  analyzer: any
  resultManager: any
  findings: any[]
  entryPoints: any[]
  executedEntryPoints: any[]
  sarif: any
}> {
  const checkerIds = options?.checkerIds ?? []
  const checkerPackIds = options?.checkerPackIds ?? ['taint-flow-sails']
  const ruleConfigFile = options?.ruleConfigFile ?? RULE_CONFIG_JS
  const entryPointMode = options?.entryPointMode ?? 'SELF_COLLECT'

  Config.analyzer = 'JavaScriptAnalyzer'
  Config.language = 'javascript'
  Config.entryPointMode = entryPointMode
  Config.ruleConfigFile = ruleConfigFile
  Config.maindirPrefix = targetDir
  Config.checkerIds = checkerIds
  Config.checkerPackIds = checkerPackIds
  if (options?.reportDir) Config.reportDir = options.reportDir

  const outputStrategyAutoRegister = new OutputStrategyAutoRegister()
  outputStrategyAutoRegister.autoRegisterAllStrategies()

  BasicRuleHandler.setPreprocessReady(false)
  BasicRuleHandler.initRules()

  const analyzer = new JsAnalyzer({
    ...Config,
    language: 'javascript',
    analyzer: 'JavaScriptAnalyzer',
    entryPointMode,
    checkerIds,
    checkerPackIds,
    ruleConfigFile,
    maindirPrefix: targetDir,
    ...(options?.reportDir ? { reportDir: options.reportDir } : {}),
  })

  await analyzer.analyzeProject(targetDir)
  const { resultManager } = analyzer.getCheckerManager()
  const allFindings = resultManager.getFindings() || {}
  const findings = (allFindings.taintflow || []) as any[]
  const outputStrategy = new TaintOutputStrategy()
  const sarif = outputStrategy.getTaintFlowAsSarif(findings, allFindings.callgraph || {})
  return {
    analyzer,
    resultManager,
    findings,
    entryPoints: analyzer.entryPoints || [],
    executedEntryPoints: analyzer.getEntryPointMetrics ? analyzer.getEntryPointMetrics() : [],
    sarif,
  }
}

async function runSailsInline(
  files: Record<string, string>,
  options?: { checkerIds?: string[]; checkerPackIds?: string[]; reportDir?: string; entryPointMode?: string }
): Promise<{
  analyzer: any
  resultManager: any
  findings: any[]
  entryPoints: any[]
  executedEntryPoints: any[]
  sarif: any
}> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-sails-test-'))
  try {
    for (const [relPath, content] of Object.entries(files)) {
      const fullPath = path.join(tmpDir, relPath)
      fs.mkdirSync(path.dirname(fullPath), { recursive: true })
      fs.writeFileSync(fullPath, content, 'utf8')
    }
    return await runAnalysisOnDir(tmpDir, options)
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true })
  }
}

function sortSarifItems(items: ExpectedSarifItem[]): ExpectedSarifItem[] {
  return items.sort((a, b) =>
    `${a.uriSuffix}:${a.src}:${a.sink}:${a.rule}:${a.attr.join(',')}`.localeCompare(
      `${b.uriSuffix}:${b.src}:${b.sink}:${b.rule}:${b.attr.join(',')}`
    )
  )
}

function summarizeSarif(results: any[]): ExpectedSarifItem[] {
  return sortSarifItems(
    results.map((r: any) => {
      const loc = r?.locations?.[0]?.physicalLocation
      const uri = String(loc?.artifactLocation?.uri || '').replace(/\\/g, '/')
      const uriSuffix = path.posix.basename(uri)
      const steps = r?.codeFlows?.[0]?.threadFlows?.[0]?.locations || []
      assert.ok(steps.length >= 2, 'SARIF codeFlows must include source and sink steps')
      const srcLoc = steps[0]?.location?.physicalLocation
      const lastLoc = steps[steps.length - 1]?.location?.physicalLocation
      const srcUri = String(srcLoc?.artifactLocation?.uri || '').replace(/\\/g, '/')
      const lastUri = String(lastLoc?.artifactLocation?.uri || '').replace(/\\/g, '/')
      assert.strictEqual(path.posix.basename(srcUri), uriSuffix)
      assert.strictEqual(path.posix.basename(lastUri), uriSuffix)
      assert.strictEqual(lastLoc?.region?.startLine, Number(loc?.region?.startLine))
      assert.ok(String(srcLoc?.region?.snippet?.text || '').includes('SOURCE:'))
      const srcLine = Number(srcLoc?.region?.startLine)
      const sinkLine = Number(loc?.region?.startLine)
      const rule = String(r?.sinkInfo?.sinkRule || '')
      const attr = Array.isArray(r?.sinkInfo?.sinkAttribute)
        ? r.sinkInfo.sinkAttribute.map(String).sort()
        : [String(r?.sinkInfo?.sinkAttribute || '')]
      return { src: srcLine, sink: sinkLine, rule, attr, uriSuffix }
    })
  )
}

function expandExecPairs(entries: Array<{ src: number; sink: number; uriSuffix: string }>): ExpectedSarifItem[] {
  const out: ExpectedSarifItem[] = []
  for (const e of entries) {
    out.push(
      { src: e.src, sink: e.sink, rule: 'child_process.exec', attr: ['NodejsCommandInjection'], uriSuffix: e.uriSuffix },
      { src: e.src, sink: e.sink, rule: 'exec', attr: ['NodejsExec'], uriSuffix: e.uriSuffix }
    )
  }
  return sortSarifItems(out)
}

function extractBindingLines(
  fnCode: string,
  reqIdx = 0,
  inputsIdx = -1,
  allowThisReq = false,
  passSource = true
): { reqLines: number[]; inputsLines: number[]; thisLines: number[]; upstreamLines: number[] } {
  const fullCode = `module.exports = { h: ${fnCode} }`
  const ast = parseCode(fullCode, '/tmp/sails-unit/api/controllers/flow.js')
  const fnNode = ast.body[0].expression.right.properties[0].value
  const b = collectSailsHandlerBindings(fnNode, reqIdx, inputsIdx, allowThisReq, passSource ? fullCode : undefined)
  const toLines = (set: Set<string>): number[] => [...new Set([...set].map((k) => Number(k.split(':')[0])))].sort((x, y) => x - y)
  return {
    reqLines: toLines(b.validReqRootSpans),
    inputsLines: toLines(b.validInputsRootSpans),
    thisLines: toLines(b.validThisSpans),
    upstreamLines: toLines(b.skipperUpstreamSpans),
  }
}

describe('Sails.js taint checker', function () {
  this.timeout(60000)

  beforeEach(() => {
    savedConfig = saveConfig()
  })

  afterEach(() => {
    restoreConfig(savedConfig)
  })

  describe('registration, canonical identity, and lifecycle isolation', () => {
    it('registers standalone taint-flow-sails pack without touching default or inner packs', () => {
      const checkerCfg = JSON.parse(fs.readFileSync(CHECKER_CONFIG, 'utf8'))
      const packCfg = JSON.parse(fs.readFileSync(CHECKER_PACK_CONFIG, 'utf8'))
      const entry = checkerCfg.find((c: any) => c.checkerId === CHECKER_ID_SAILS)
      assert.ok(entry)
      assert.strictEqual(entry.checkerPath, 'checker/taint/js/sails/sails-taint-checker.ts')
      const sailsPack = packCfg.find((p: any) => p.checkerPackId === 'taint-flow-sails')
      assert.deepStrictEqual(sailsPack.checkerIds, [CHECKER_ID_SAILS, 'callgraph', 'sanitizer'])
      const defaultPack = packCfg.find((p: any) => p.checkerPackId === 'taint-flow-javascript-default')
      const innerPack = packCfg.find((p: any) => p.checkerPackId === 'taint-flow-javascript-inner')
      assert.strictEqual(defaultPack.checkerIds.includes(CHECKER_ID_SAILS), false)
      assert.strictEqual(innerPack.checkerIds.includes(CHECKER_ID_SAILS), false)
    })

    it('subclasses ExpressTaintChecker and overrides triggerAtIdentifier as a no-op', () => {
      const dummyRm = { getFindings: () => ({}), newFinding: () => {} }
      const checker = new SailsTaintChecker(dummyRm)
      assert.strictEqual(checker instanceof ExpressTaintChecker, true)
      assert.strictEqual(checker.getCheckerId(), CHECKER_ID_SAILS)
      assert.strictEqual(checker.taintTagName, TAINT_TAG_NAME_SAILS)
      assert.notStrictEqual(checker.triggerAtIdentifier, ExpressTaintChecker.prototype.triggerAtIdentifier)
      assert.strictEqual(checker.triggerAtIdentifier(), undefined)
    })

    it('distinguishes redirects (slash and http/https), controller actions, and route addresses', () => {
      assert.strictEqual(normalizeControllerName('UserController'), 'user')
      assert.strictEqual(normalizeControllerName('admin/JobController.ts'), 'admin/job')
      assert.strictEqual(normalizeActionIdentity('UserController.findOne'), 'user/findone')
      assert.strictEqual(normalizeActionIdentity('user.findOne'), 'user/findone')
      assert.strictEqual(normalizeActionIdentity('user/findone'), 'user/findone')
      assert.strictEqual(normalizeActionIdentity('UserController', 'findOne'), 'user/findone')
      assert.strictEqual(normalizeActionIdentity('admin/JobController.run'), 'admin/job/run')
      assert.strictEqual(extractStandaloneActionPath('D:\\app\\api\\controllers\\user\\find-one.js'), 'user/find-one')
      assert.strictEqual(isSailsRouteAddressKey('GET /user/:id'), true)
      assert.strictEqual(isSailsRouteAddressKey('description'), false)
      assert.deepStrictEqual(parseSailsStringRouteTarget('/login', '/config/routes.js'), {
        kind: 'redirect',
        sourcefile: '/config/routes.js',
      })
      assert.deepStrictEqual(parseSailsStringRouteTarget('https://example.com/new', '/config/routes.js'), {
        kind: 'redirect',
        sourcefile: '/config/routes.js',
      })
      assert.deepStrictEqual(parseSailsStringRouteTarget('http://example.com/old', '/config/routes.js'), {
        kind: 'redirect',
        sourcefile: '/config/routes.js',
      })
      assert.deepStrictEqual(parseSailsStringRouteTarget('UserController.findOne', '/config/routes.js'), {
        kind: 'action',
        actionId: 'user/findone',
        sourcefile: '/config/routes.js',
      })
    })

    it('isolates repeated initialization on the same checker instance without disturbing unrelated entrypoints', () => {
      const dummyRm = { getFindings: () => ({}), newFinding: () => {} }
      const checker = new SailsTaintChecker(dummyRm)
      checker.sourceScope = { value: [] }
      checker.checkerRuleConfigContent = {}
      const unrelatedEp = { functionName: 'unrelated', filePath: 'other.js' }
      const routesKey = '/proj-a/config/routes.js'
      const sailsAst = parseCode("module.exports.routes = { 'GET /a': (req, res) => req.query.x }", routesKey)
      const analyzer1 = {
        entryPoints: [unrelatedEp],
        topScope: { context: { funcs: {}, modules: { members: new Map([[routesKey, { vtype: 'object', qid: 'routes' }]]) } } },
        fileManager: { [routesKey]: { astNode: sailsAst } },
      }
      Config.analyzer = 'JavaScriptAnalyzer'
      Config.entryPointMode = 'SELF_COLLECT'
      checker.triggerAtStartOfAnalyze(analyzer1)
      assert.strictEqual(analyzer1.entryPoints.length, 2)
      checker.triggerAtStartOfAnalyze(analyzer1)
      assert.strictEqual(analyzer1.entryPoints.length, 2)
      Config.entryPointMode = 'ONLY_CUSTOM'
      checker.triggerAtStartOfAnalyze(analyzer1)
      assert.deepStrictEqual(analyzer1.entryPoints, [unrelatedEp])
      Config.entryPointMode = 'SELF_COLLECT'
      const plainAst = parseCode('module.exports = { ok: true }', '/proj-b/app.js')
      const analyzer2 = {
        entryPoints: [unrelatedEp],
        topScope: { context: { funcs: {}, modules: { members: new Map() } } },
        fileManager: { '/proj-b/app.js': { astNode: plainAst } },
      }
      checker.triggerAtStartOfAnalyze(analyzer2)
      assert.deepStrictEqual(analyzer2.entryPoints, [unrelatedEp])
    })

    it('handles cyclic, indirect cyclic, self-containing, and over-depth ASTs safely', () => {
      const valid = parseCode('function f(req) { return req.query.x }', '/a.js').body[0]
      assert.strictEqual(collectSailsHandlerBindings(valid, 0, -1, false).validReqRootSpans.size, 1)

      const directCycle: any = { type: 'ScopedStatement' }
      directCycle.body = directCycle
      assert.strictEqual(collectSailsHandlerBindings({ type: 'FunctionDefinition', parameters: [], body: directCycle }, 0, -1, false).validReqRootSpans.size, 0)

      const a: any = { type: 'ScopedStatement' }
      const b: any = { type: 'ScopedStatement', body: a }
      a.body = b
      assert.strictEqual(collectSailsHandlerBindings({ type: 'FunctionDefinition', parameters: [], body: a }, 0, -1, false).validReqRootSpans.size, 0)

      const selfArr: any = { type: 'ScopedStatement', body: [] }
      selfArr.body.push(selfArr)
      assert.strictEqual(collectSailsHandlerBindings({ type: 'FunctionDefinition', parameters: [], body: selfArr }, 0, -1, false).validReqRootSpans.size, 0)

      let deepBlock: any = { type: 'Identifier', name: 'req' }
      for (let i = 0; i < 80; i++) deepBlock = { type: 'ScopedStatement', body: [deepBlock] }
      assert.strictEqual(collectSailsHandlerBindings({ type: 'FunctionDefinition', parameters: [], body: deepBlock }, 0, -1, false).validReqRootSpans.size, 0)

      const cyclicChain: any = { type: 'MemberAccess', computed: false, property: { type: 'Identifier', name: 'x' } }
      cyclicChain.object = cyclicChain
      assert.strictEqual(extractAccessChain(cyclicChain), undefined)

      let deepChain: any = { type: 'Identifier', name: 'req' }
      for (let i = 0; i < 40; i++) {
        deepChain = { type: 'MemberAccess', object: deepChain, property: { type: 'Identifier', name: `p${i}` }, computed: false }
      }
      assert.strictEqual(extractAccessChain(deepChain), undefined)
    })
  })

  describe('branch-sensitive control-flow and lexical this matrix', () => {
    it('tracks ternary aliases (both orders) and dual req+inputs roles', () => {
      const t1 = extractBindingLines('function (req, flag) { const r = flag ? req : safe; return r.query.a }')
      const t2 = extractBindingLines('function (req, flag) { const r = flag ? safe : req; return r.query.a }')
      assert.deepStrictEqual(t1.reqLines, [1])
      assert.deepStrictEqual(t2.reqLines, [1])

      const dual = extractBindingLines(
        'function (inputs, exits, flag) { const src = flag ? inputs : this.req; return [src.q, src.query.a] }',
        -1,
        0,
        true
      )
      assert.strictEqual(dual.inputsLines.includes(1), true, 'dual role must keep inputs')
      assert.strictEqual(dual.reqLines.includes(1), true, 'dual role must keep req')
    })

    it('captures intermediate throw snapshots, excludes stale overwrites, and preserves break through try/finally', () => {
      const safeBeforeThrow = extractBindingLines(
        [
          'function (req) {',
          '  let out = req',
          '  let seen = null',
          '  try {',
          '    out = safe',
          '    throw new Error("boom")',
          '  } catch (e) {',
          '    seen = out.query.caught',
          '  }',
          '  return seen',
          '}',
        ].join('\n')
      )
      assert.strictEqual(safeBeforeThrow.reqLines.includes(8), false, 'safe overwrite before throw must not keep stale pre-try req')

      const aliasBeforeMayThrow = extractBindingLines(
        [
          'function (req, mayThrow) {',
          '  let out = safe',
          '  try {',
          '    out = req',
          '    mayThrow()',
          '    out = safe',
          '  } catch (e) {',
          '    return out.query.caught',
          '  }',
          '}',
        ].join('\n')
      )
      assert.strictEqual(aliasBeforeMayThrow.reqLines.includes(8), true, 'catch must see req assigned before mayThrow()')

      const breakInTryFinally = extractBindingLines(
        [
          'function (req, cond) {',
          '  let out = req',
          '  for (let i = 0; i < 2; i++) {',
          '    try {',
          '      out = safe',
          '      break',
          '    } finally {',
          '      void 0',
          '    }',
          '    out = req',
          '  }',
          '  return out.query.after',
          '}',
        ].join('\n')
      )
      assert.strictEqual(breakInTryFinally.reqLines.includes(12), true, 'zero-iteration loop path preserves req')

      const hoisted = extractBindingLines('function (req) {\n  function req() { return 1 }\n  return req.query.x\n}')
      assert.deepStrictEqual(hoisted.reqLines, [])

      // P1-3: throwing if condition inside try captures pre-condition req binding.
      const throwIfCond = extractBindingLines(
        [
          'function (req, mayThrow) {',
          '  let out = safe',
          '  try {',
          '    out = req',
          '    if (mayThrow()) { out = safe }',
          '    out = safe',
          '  } catch (e) {',
          '    return out.query.caught',
          '  }',
          '}',
        ].join('\n')
      )
      assert.strictEqual(throwIfCond.reqLines.includes(8), true, 'throwing if condition must feed catch snapshot')

      // P1-3: break inside try overridden by throw inside finally routes throw to outer catch.
      const breakOverriddenByThrow = extractBindingLines(
        [
          'function (req) {',
          '  let out = safe',
          '  try {',
          '    for (let i = 0; i < 1; i++) {',
          '      try { out = req; break } finally { throw new Error("override") }',
          '    }',
          '  } catch (e) {',
          '    return out.query.outerCatch',
          '  }',
          '}',
        ].join('\n')
      )
      assert.strictEqual(breakOverriddenByThrow.reqLines.includes(8), true, 'throw in finally must propagate from break channel')

      // P1-3: continue advances through loop update expression.
      const continueUpdate = extractBindingLines(
        [
          'function (req, cond) {',
          '  let out = req',
          '  do {',
          '    continue',
          '  } while ((out = safe, cond))',
          '  return out.query.after',
          '}',
        ].join('\n')
      )
      assert.strictEqual(continueUpdate.reqLines.includes(6), false, 'continue path must run post-test update')

      // R5 P1-3: throwing switch-case test after out = req vs out = {}.
      const switchTestThrowPos = extractBindingLines(
        [
          'function (req, x, boom) {',
          '  let out = req',
          '  try {',
          '    switch (x) {',
          '      case boom(): break',
          '    }',
          '    out = safe',
          '  } catch (e) {',
          '    return out.query.caught',
          '  }',
          '}',
        ].join('\n')
      )
      assert.strictEqual(switchTestThrowPos.reqLines.includes(9), true)

      const switchTestThrowNeg = extractBindingLines(
        [
          'function (req, x, boom) {',
          '  let out = {}',
          '  try {',
          '    switch (x) {',
          '      case boom(): break',
          '    }',
          '    out = req',
          '  } catch (e) {',
          '    return out.query.caught',
          '  }',
          '}',
        ].join('\n')
      )
      assert.strictEqual(switchTestThrowNeg.reqLines.includes(9), false)

      // R5 P1-3: throwing loop update after out = req; continue.
      const loopUpdateThrow = extractBindingLines(
        [
          'function (req, cond, boom) {',
          '  let out = safe',
          '  try {',
          '    for (let i = 0; cond; boom()) {',
          '      out = req',
          '      continue',
          '    }',
          '  } catch (e) {',
          '    return out.query.caught',
          '  }',
          '}',
        ].join('\n')
      )
      assert.strictEqual(loopUpdateThrow.reqLines.includes(9), true)

      // R5 P1-3: throwing post-test do..while condition after out = req.
      const doWhileThrow = extractBindingLines(
        [
          'function (req, boom) {',
          '  let out = safe',
          '  try {',
          '    do {',
          '      out = req',
          '    } while (boom())',
          '  } catch (e) {',
          '    return out.query.caught',
          '  }',
          '}',
        ].join('\n')
      )
      assert.strictEqual(doWhileThrow.reqLines.includes(8), true)

      // R6 P1-3: deterministic overwrite in do..while before throwing condition must NOT leak pre-loop req.
      const doWhileOverwriteNeg = extractBindingLines(
        [
          'function (req, boom) {',
          '  let out = req',
          '  try {',
          '    do {',
          '      out = {}',
          '    } while (boom())',
          '  } catch (e) {',
          '    return out.query.caught',
          '  }',
          '}',
        ].join('\n')
      )
      assert.strictEqual(doWhileOverwriteNeg.reqLines.includes(8), false)

      // R6 P1-3: switch fallthrough from case 1 must NOT leak into case boom() test throw snapshot.
      const switchFallthroughNeg = extractBindingLines(
        [
          'function (req, x, boom) {',
          '  let out = {}',
          '  try {',
          '    switch (x) {',
          '      case 1: out = req',
          '      case boom(): break',
          '    }',
          '  } catch (e) {',
          '    return out.query.caught',
          '  }',
          '}',
        ].join('\n')
      )
      assert.strictEqual(switchFallthroughNeg.reqLines.includes(9), false)

      // R7 P1-1: throwing pre-test loop conditions (while / for) capture pre-condition req binding.
      const whileCondThrow = extractBindingLines(
        [
          'function (req, boom) {',
          '  let out = req',
          '  try {',
          '    while (boom()) { out = {} }',
          '    out = {}',
          '  } catch (e) {',
          '    return out.query.caught',
          '  }',
          '}',
        ].join('\n')
      )
      assert.strictEqual(whileCondThrow.reqLines.includes(7), true)

      const forCondThrow = extractBindingLines(
        [
          'function (req, boom) {',
          '  let out = req',
          '  try {',
          '    for (; boom(); ) { out = {} }',
          '    out = {}',
          '  } catch (e) {',
          '    return out.query.caught',
          '  }',
          '}',
        ].join('\n')
      )
      assert.strictEqual(forCondThrow.reqLines.includes(7), true)
    })

    it('distinguishes nested arrow lexical this from nested regular function this', () => {
      const res = extractBindingLines(
        [
          'async function (inputs, exits) {',
          '  const arrow = () => this.req.param("ok")',
          '  const regular = function () { return this.req.param("no") }',
          '  return [arrow, regular]',
          '}',
        ].join('\n'),
        -1,
        0,
        true,
        true
      )
      assert.deepStrictEqual(res.thisLines, [2], 'nested arrow inherits this; regular function resets this')

      const arrowCode = 'const a = async () => this.req.x; const b = function () { return this.req.x }'
      const ast = parseCode(arrowCode, '/tmp/arr.js')
      assert.strictEqual(isArrowFunctionFromSource(ast.body[0].init, arrowCode), true)
      assert.strictEqual(isArrowFunctionFromSource(ast.body[1].init, arrowCode), false)
    })
  })

  describe('end-to-end Sails CJS, TS, routing, policies, blueprints, and source precision', () => {
    it('detects only reachable CJS handlers and activated policies', async () => {
      const { findings, sarif, entryPoints } = await runAnalysisOnDir(path.join(SAILS_FIXTURE_DIR, 'cjs-app'))
      assert.deepStrictEqual(
        entryPoints.map((e: any) => e.functionName).sort(),
        [
          'inline_route_get__inline',
          'policy.isAuth',
          'search',
          'user/create',
          'user/dumpall',
          'user/find-one',
          'user/findone',
        ]
      )
      const actual = summarizeSarif(sarif?.runs?.[0]?.results || [])
      const expected = sortSarifItems([
        ...expandExecPairs([
          { src: 5, sink: 6, uriSuffix: 'UserController.js' },
          { src: 11, sink: 12, uriSuffix: 'UserController.js' },
          { src: 17, sink: 18, uriSuffix: 'UserController.js' },
          { src: 12, sink: 13, uriSuffix: 'search.js' },
          { src: 14, sink: 15, uriSuffix: 'search.js' },
          { src: 12, sink: 12, uriSuffix: 'find-one.js' },
          { src: 4, sink: 5, uriSuffix: 'isAuth.js' },
        ]),
        { src: 13, sink: 14, rule: 'child_process.exec', attr: ['NodejsCommandInjection'], uriSuffix: 'routes.js' },
        { src: 13, sink: 14, rule: 'child_process.exec', attr: ['NodejsExec'], uriSuffix: 'routes.js' },
      ])
      assert.strictEqual(findings.length, expected.length)
      assert.deepStrictEqual(actual, expected)
    })

    it('detects reachable TS handlers and authentic Skipper upload callback metadata', async () => {
      const { findings, sarif, entryPoints } = await runAnalysisOnDir(path.join(SAILS_FIXTURE_DIR, 'ts-app'))
      assert.deepStrictEqual(
        entryPoints.map((e: any) => e.functionName).sort(),
        ['item/findone', 'item/upload', 'items/lookup', 'policy.requireToken']
      )
      const actual = summarizeSarif(sarif?.runs?.[0]?.results || [])
      const expected = expandExecPairs([
        { src: 5, sink: 6, uriSuffix: 'ItemController.ts' },
        { src: 17, sink: 17, uriSuffix: 'ItemController.ts' },
        { src: 9, sink: 9, uriSuffix: 'lookup.ts' },
        { src: 10, sink: 11, uriSuffix: 'lookup.ts' },
        { src: 4, sink: 5, uriSuffix: 'requireToken.ts' },
      ])
      assert.strictEqual(findings.length, expected.length)
      assert.deepStrictEqual(actual, expected)
    })

    it('handles dual-role alias evaluation order (flag ? inputs : this.req and reversed)', async () => {
      const { findings } = await runSailsInline({
        'config/routes.js': "module.exports.routes = { 'POST /a': 'dual-a', 'POST /b': 'dual-b' }",
        'api/controllers/dual-a.js': [
          "const { exec } = require('child_process')",
          'module.exports = {',
          '  inputs: { q: { type: "string" } },',
          '  fn: async function (inputs, exits) {',
          '    const useInputs = Boolean(process.env.USE_INPUTS)',
          '    const src = useInputs ? inputs : this.req',
          '    exec(src.q)',
          '    exec(src.query.cmd)',
          '    exec(String(src.internalOnly || ""))',
          '    exec(String(inputs.query || ""))',
          '    return exits.success()',
          '  },',
          '}',
        ].join('\n'),
        'api/controllers/dual-b.js': [
          "const { exec } = require('child_process')",
          'module.exports = {',
          '  inputs: { q: { type: "string" } },',
          '  fn: async function (inputs, exits) {',
          '    const useReq = Boolean(process.env.USE_REQ)',
          '    const src = useReq ? this.req : inputs',
          '    exec(src.q)',
          '    exec(src.query.cmd)',
          '    exec(String(src.internalOnly || ""))',
          '    return exits.success()',
          '  },',
          '}',
        ].join('\n'),
      })
      assert.strictEqual(findings.length, 8)
    })

    it('supports declaration-time binding snapshots, named functions, mixed arrays, and redirect revocation', async () => {
      const { findings, entryPoints } = await runSailsInline({
        'config/routes.js': [
          "const { exec } = require('child_process')",
          'function namedMw(req, res, next) { exec(req.header("x-named")); return next() }',
          "let target = 'JobController.first'",
          "const beforeRoutes = { 'GET /before': target, 'GET /mix': [namedMw, { action: 'job/run' }] }",
          "target = 'JobController.second'",
          "const afterRoutes = { 'GET /after': target, 'GET /revoked': 'JobController.revoked', 'GET /revoked': 'https://example.com' }",
          'module.exports.routes = { ...beforeRoutes }',
          'module.exports.routes = beforeRoutes',
        ].join('\n'),
        'api/controllers/JobController.js': [
          "const { exec } = require('child_process')",
          'module.exports = {',
          '  first: (req, res) => { exec(req.query.f); return res.ok() },',
          '  second: (req, res) => { exec(req.query.s); return res.ok() },',
          '  run: (req, res) => { exec(req.query.cmd); return res.ok() },',
          '  revoked: (req, res) => { exec(req.query.r); return res.ok() },',
          '}',
        ].join('\n'),
      })
      assert.deepStrictEqual(entryPoints.map((e: any) => e.functionName).sort(), [
        'inline_route_get__mix_0',
        'job/first',
        'job/run',
      ])
      assert.strictEqual(findings.length, 6)

      const afterRes = await runSailsInline({
        'config/routes.js': [
          "let target = 'JobController.first'",
          "const early = { 'GET /x': target }",
          "target = 'JobController.second'",
          "module.exports.routes = { 'GET /x': target, 'GET /revoked': 'JobController.revoked', 'GET /revoked': '/login' }",
          'void early',
        ].join('\n'),
        'api/controllers/JobController.js': [
          "const { exec } = require('child_process')",
          'module.exports = {',
          '  first: (req, res) => { exec(req.query.f); return res.ok() },',
          '  second: (req, res) => { exec(req.query.s); return res.ok() },',
          '  revoked: (req, res) => { exec(req.query.r); return res.ok() },',
          '}',
        ].join('\n'),
      })
      assert.deepStrictEqual(afterRes.entryPoints.map((e: any) => e.functionName).sort(), ['job/second'])
      assert.strictEqual(afterRes.findings.length, 2)
    })

    it('covers the 7-case Skipper upload(cb) and upload(options, cb) matrix', async () => {
      const cases = [
        { code: "req.file('a').upload((err, files) => { exec(files[0].filename) })", expected: 2 },
        { code: "req.file('a').upload({ maxBytes: 10 }, (err, files) => { exec(files[0].filename) })", expected: 2 },
        { code: "req.file('a').upload({ maxBytes: 10 }, (err, files) => { exec(files[0].type) })", expected: 2 },
        { code: "req.file('a').upload((err, files) => { exec(err.filename) })", expected: 0 },
        { code: "const u = req.file('a'); exec(u.filename)", expected: 0 },
        { code: "const u = req.file('a'); exec(u.fieldName)", expected: 0 },
        { code: "req.file('a').upload((err, files) => { exec(files.nested.deep.filename) })", expected: 0 },
      ]
      for (const c of cases) {
        const res = await runSailsInline({
          'config/routes.js': "module.exports.routes = { 'POST /up': 'UpController.run' }",
          'api/controllers/UpController.js': `const { exec } = require('child_process'); module.exports = { run: (req, res) => { ${c.code}; return res.ok() } }`,
        })
        assert.strictEqual(res.findings.length, c.expected, `Skipper case failed: ${c.code}`)
      }
    })

    it('enforces valid Sails v1 policy syntax including naked namespace wildcard and string arrays', async () => {
      const { entryPoints, findings } = await runSailsInline({
        'app1/config/blueprints.js': 'module.exports.blueprints = { actions: true }',
        'app1/config/routes.js': "module.exports.routes = { 'GET /forced': 'LockedController.forced' }",
        'app1/config/policies.js': [
          'module.exports.policies = {',
          "  '*': false,",
          "  'admin/*': 'requireAdmin',",
          "  'admin/health': true,",
          "  UserController: { findOne: ['isAuth', 'isAdmin'], blocked: false },",
          "  'locked/forced': true,",
          '}',
        ].join('\n'),
        'app1/api/policies/requireAdmin.js': "const { exec } = require('child_process'); module.exports = (req, res, next) => { exec(req.header('x-a')); return next() }",
        'app1/api/policies/isAuth.js': "const { exec } = require('child_process'); module.exports = (req, res, next) => { exec(req.header('x-u')); return next() }",
        'app1/api/policies/isAdmin.js': "const { exec } = require('child_process'); module.exports = (req, res, next) => { exec(req.header('x-adm')); return next() }",
        'app1/api/controllers/UserController.js': [
          "const { exec } = require('child_process')",
          'module.exports = {',
          '  findOne: (req, res) => { exec(req.query.u); return res.ok() },',
          '  blocked: (req, res) => { exec(req.query.b); return res.ok() },',
          '  defaultDenied: (req, res) => { exec(req.query.d); return res.ok() },',
          '}',
        ].join('\n'),
        'app1/api/controllers/admin.js': "const { exec } = require('child_process'); module.exports = { inputs: { x: { type: 'string' } }, fn: async function(inputs, exits) { exec(inputs.x); return exits.success() } }",
        'app1/api/controllers/administrator.js': "const { exec } = require('child_process'); module.exports = { inputs: { x: { type: 'string' } }, fn: async function(inputs, exits) { exec(inputs.x); return exits.success() } }",
        'app1/api/controllers/admin/panel.js': "const { exec } = require('child_process'); module.exports = { inputs: { k: { type: 'string' } }, fn: async function(inputs, exits) { exec(inputs.k); return exits.success() } }",
        'app1/api/controllers/admin/health.js': "const { exec } = require('child_process'); module.exports = { inputs: { h: { type: 'string' } }, fn: async function(inputs, exits) { exec(inputs.h); return exits.success() } }",
        'app1/api/controllers/LockedController.js': "const { exec } = require('child_process'); module.exports = { _config: { actions: false }, forced: (req, res) => { exec(req.query.f); return res.ok() }, hidden: (req, res) => { exec(req.query.h); return res.ok() } }",
        'app2/config/routes.js': "module.exports.routes = { 'GET /x': 'OtherController.x' }",
        'app2/api/policies/isAuth.js': "const { exec } = require('child_process'); module.exports = (req, res, next) => { exec(req.header('x-other')); return next() }",
        'app2/api/controllers/OtherController.js': "const { exec } = require('child_process'); module.exports = { x: (req, res) => { exec(req.query.o); return res.ok() } }",
      })
      const names = entryPoints.map((e: any) => e.functionName).sort()
      assert.deepStrictEqual(names, [
        'admin',
        'admin/health',
        'admin/panel',
        'locked/forced',
        'other/x',
        'policy.isAdmin',
        'policy.isAuth',
        'policy.requireAdmin',
        'user/findone',
      ])
      assert.strictEqual(
        entryPoints.filter((e: any) => e.functionName === 'policy.isAuth').every((e: any) =>
          String(e.filePath).replace(/\\/g, '/').includes('/app1/api/policies/isAuth.js')
        ),
        true
      )
      assert.strictEqual(findings.length, 18)

      // Negative parser check: invalid mixed boolean inside policy array is rejected (ignored).
      const invalidArr = await runSailsInline({
        'config/routes.js': "module.exports.routes = { 'GET /x': 'BadController.x' }",
        'config/policies.js': "module.exports.policies = { BadController: { x: ['isAuth', false] } }",
        'api/policies/isAuth.js': "const { exec } = require('child_process'); module.exports = (req, res, next) => { exec(req.header('x')); return next() }",
        'api/controllers/BadController.js': "const { exec } = require('child_process'); module.exports = { x: (req, res) => { exec(req.query.x); return res.ok() } }",
      })
      assert.deepStrictEqual(invalidArr.entryPoints.map((e: any) => e.functionName), ['bad/x'])

      // R6 P1-2: singleton boolean policy arrays [true] and [false].
      const singletonBool = await runSailsInline({
        'config/routes.js': "module.exports.routes = { 'GET /allow': 'BoolController.allow', 'GET /deny': 'BoolController.deny' }",
        'config/policies.js': "module.exports.policies = { '*': false, 'bool/allow': [true], 'bool/deny': [false] }",
        'api/controllers/BoolController.js': "const { exec } = require('child_process'); module.exports = { allow: (req, res) => { exec(req.query.a); return res.ok() }, deny: (req, res) => { exec(req.query.d); return res.ok() } }",
      })
      assert.deepStrictEqual(singletonBool.entryPoints.map((e: any) => e.functionName), ['bool/allow'])
      assert.strictEqual(singletonBool.findings.length, 2)
    })

    it('distinguishes explicit, empty, omitted, and aliased Actions2 inputs schemas', async () => {
      const { findings, entryPoints } = await runSailsInline({
        'config/routes.js': "module.exports.routes = { 'GET /a': 'explicit', 'GET /b': 'empty-in', 'GET /c': 'omitted-in', 'GET /d': 'aliased-in' }",
        'api/controllers/explicit.js': "const { exec } = require('child_process'); module.exports = { inputs: { cmd: { type: 'string' } }, fn: async function(inputs, exits) { exec(inputs.cmd); exec(String(inputs.secret || '')); return exits.success() } }",
        'api/controllers/empty-in.js': "const { exec } = require('child_process'); module.exports = { inputs: {}, fn: async function(inputs, exits) { exec(String(inputs.cmd || '')); return exits.success() } }",
        'api/controllers/omitted-in.js': "const { exec } = require('child_process'); module.exports = { fn: async function(inputs, exits) { exec(String(inputs.internalOnly || '')); return exits.success() } }",
        'api/controllers/aliased-in.js': "const { exec } = require('child_process'); const schema = { q: { type: 'string' } }; module.exports = { inputs: schema, fn: async function(inputs, exits) { exec(inputs.q); exec(String(inputs.no || '')); return exits.success() } }",
      })
      assert.deepStrictEqual(entryPoints.map((e: any) => e.functionName).sort(), ['aliased-in', 'empty-in', 'explicit', 'omitted-in'])
      assert.strictEqual(findings.length, 4)
    })

    it('covers the 17-case Multer/config.http req.files matrix and core APIs with string sinks', async () => {
      assert.deepStrictEqual(SAILS_MIDDLEWARE_REQ_SOURCE_PREFIXES, ['files'])
      const multerCases: Array<{
        label: string
        files: Record<string, string>
        expected: number
        byController: Record<string, number>
      }> = [
        {
          label: 'unused import',
          files: {
            'config/routes.js': "module.exports.routes = { 'POST /u': 'UpController.run' }",
            'api/controllers/UpController.js': "const multer = require('multer'); const { exec } = require('child_process'); module.exports = { run: (req, res) => { exec(req.files[0].originalname); return res.ok() } }",
          },
          expected: 0,
          byController: {},
        },
        {
          label: 'constructed instance only',
          files: {
            'config/http.js': "const multer = require('multer'); module.exports.http = { middleware: { order: ['upload', 'router'], upload: multer({ dest: '/tmp' }) } }",
            'config/routes.js': "module.exports.routes = { 'POST /u': 'UpController.run' }",
            'api/controllers/UpController.js': "const { exec } = require('child_process'); module.exports = { run: (req, res) => { exec(req.files[0].originalname); return res.ok() } }",
          },
          expected: 0,
          byController: {},
        },
        {
          label: 'after router in order',
          files: {
            'config/http.js': "const multer = require('multer'); const u = multer({ dest: '/tmp' }); module.exports.http = { middleware: { order: ['router', 'upload'], upload: u.array('f') } }",
            'config/routes.js': "module.exports.routes = { 'POST /u': 'UpController.run' }",
            'api/controllers/UpController.js': "const { exec } = require('child_process'); module.exports = { run: (req, res) => { exec(req.files[0].originalname); return res.ok() } }",
          },
          expected: 0,
          byController: {},
        },
        {
          label: 'mounted .single()',
          files: {
            'config/http.js': "const multer = require('multer'); const u = multer({ dest: '/tmp' }); module.exports.http = { middleware: { order: ['upload', 'router'], upload: u.single('f') } }",
            'config/routes.js': "module.exports.routes = { 'POST /u': 'UpController.run' }",
            'api/controllers/UpController.js': "const { exec } = require('child_process'); module.exports = { run: (req, res) => { exec(req.files[0].originalname); return res.ok() } }",
          },
          expected: 0,
          byController: {},
        },
        {
          label: 'mounted .none()',
          files: {
            'config/http.js': "const multer = require('multer'); const u = multer({ dest: '/tmp' }); module.exports.http = { middleware: { order: ['upload', 'router'], upload: u.none() } }",
            'config/routes.js': "module.exports.routes = { 'POST /u': 'UpController.run' }",
            'api/controllers/UpController.js': "const { exec } = require('child_process'); module.exports = { run: (req, res) => { exec(req.files[0].originalname); return res.ok() } }",
          },
          expected: 0,
          byController: {},
        },
        {
          label: 'mounted .array() before router',
          files: {
            'config/http.js': "const multer = require('multer'); const u = multer({ dest: '/tmp' }); module.exports.http = { middleware: { order: ['upload', 'router'], upload: u.array('f') } }",
            'config/routes.js': "module.exports.routes = { 'POST /u': 'UpController.run' }",
            'api/controllers/UpController.js': "const { exec } = require('child_process'); module.exports = { run: (req, res) => { exec(req.files[0].originalname); return res.ok() } }",
          },
          expected: 2,
          byController: { 'UpController.js': 2 },
        },
        {
          label: 'mounted .any() before router',
          files: {
            'config/http.js': "const multer = require('multer'); module.exports.http = { middleware: { order: ['upload', 'router'], upload: multer({ dest: '/tmp' }).any() } }",
            'config/routes.js': "module.exports.routes = { 'POST /u': 'UpController.run' }",
            'api/controllers/UpController.js': "const { exec } = require('child_process'); module.exports = { run: (req, res) => { exec(req.files[0].originalname); return res.ok() } }",
          },
          expected: 2,
          byController: { 'UpController.js': 2 },
        },
        {
          label: 'route-specific mw isolates OtherController (2) from UpController (0)',
          files: {
            'config/routes.js': "const multer = require('multer'); const u = multer({ dest: '/tmp' }); module.exports.routes = { 'POST /other': [u.array('f'), 'OtherController.run'], 'POST /u': 'UpController.run' }",
            'api/controllers/OtherController.js': "const { exec } = require('child_process'); module.exports = { run: (req, res) => { exec(req.files[0].originalname); return res.ok() } }",
            'api/controllers/UpController.js': "const { exec } = require('child_process'); module.exports = { run: (req, res) => { exec(req.files[0].originalname); return res.ok() } }",
          },
          expected: 2,
          byController: { 'OtherController.js': 2 },
        },
        {
          label: 'reassigned multer variable revokes provenance',
          files: {
            'config/http.js': "const multer = require('multer'); let u = multer({ dest: '/tmp' }); u = { array: () => (req, res, next) => next() }; module.exports.http = { middleware: { order: ['upload', 'router'], upload: u.array('f') } }",
            'config/routes.js': "module.exports.routes = { 'POST /u': 'UpController.run' }",
            'api/controllers/UpController.js': "const { exec } = require('child_process'); module.exports = { run: (req, res) => { exec(req.files[0].originalname); return res.ok() } }",
          },
          expected: 0,
          byController: {},
        },
        {
          label: 'pre-built reqFiles mw in config/http survives later u reassignment',
          files: {
            'config/http.js': "const multer = require('multer'); let u = multer({ dest: '/tmp' }); const upload = u.array('f'); u = { array: () => (req, res, next) => next() }; module.exports.http = { middleware: { order: ['upload', 'router'], upload } }",
            'config/routes.js': "module.exports.routes = { 'POST /u': 'UpController.run' }",
            'api/controllers/UpController.js': "const { exec } = require('child_process'); module.exports = { run: (req, res) => { exec(req.files[0].originalname); return res.ok() } }",
          },
          expected: 2,
          byController: { 'UpController.js': 2 },
        },
        {
          label: 'pre-built reqFiles mw in route array survives later u reassignment',
          files: {
            'config/routes.js': "const multer = require('multer'); let u = multer({ dest: '/tmp' }); const upload = u.array('f'); u = { array: () => (req, res, next) => next() }; module.exports.routes = { 'POST /other': [upload, 'OtherController.run'], 'POST /u': 'UpController.run' }",
            'api/controllers/OtherController.js': "const { exec } = require('child_process'); module.exports = { run: (req, res) => { exec(req.files[0].originalname); return res.ok() } }",
            'api/controllers/UpController.js': "const { exec } = require('child_process'); module.exports = { run: (req, res) => { exec(req.files[0].originalname); return res.ok() } }",
          },
          expected: 2,
          byController: { 'OtherController.js': 2 },
        },
        {
          label: 'non-upload mw built before u becomes multer stays negative in config/http',
          files: {
            'config/http.js': "const multer = require('multer'); let u = { array: () => (req, res, next) => next() }; const upload = u.array('f'); u = multer({ dest: '/tmp' }); module.exports.http = { middleware: { order: ['upload', 'router'], upload } }",
            'config/routes.js': "module.exports.routes = { 'POST /u': 'UpController.run' }",
            'api/controllers/UpController.js': "const { exec } = require('child_process'); module.exports = { run: (req, res) => { exec(req.files[0].originalname); return res.ok() } }",
          },
          expected: 0,
          byController: {},
        },
        {
          label: 'non-upload mw built before u becomes multer stays negative in route array',
          files: {
            'config/routes.js': "const multer = require('multer'); let u = { array: () => (req, res, next) => next() }; const upload = u.array('f'); u = multer({ dest: '/tmp' }); module.exports.routes = { 'POST /other': [upload, 'OtherController.run'] }",
            'api/controllers/OtherController.js': "const { exec } = require('child_process'); module.exports = { run: (req, res) => { exec(req.files[0].originalname); return res.ok() } }",
          },
          expected: 0,
          byController: {},
        },
        {
          label: 'Case A: routes snapshot keeps genuine upload after later reassignment to fake',
          files: {
            'config/routes.js': "const multer = require('multer'); let upload = multer({ dest: '/tmp' }).array('f'); const routes = { 'POST /other': [upload, 'OtherController.run'], 'POST /u': 'UpController.run' }; upload = (req, res, next) => next(); module.exports.routes = routes",
            'api/controllers/OtherController.js': "const { exec } = require('child_process'); module.exports = { run: (req, res) => { exec(req.files[0].originalname); return res.ok() } }",
            'api/controllers/UpController.js': "const { exec } = require('child_process'); module.exports = { run: (req, res) => { exec(req.files[0].originalname); return res.ok() } }",
          },
          expected: 2,
          byController: { 'OtherController.js': 2 },
        },
        {
          label: 'Case B: routes snapshot keeps fake upload negative after later reassignment to genuine',
          files: {
            'config/routes.js': "const multer = require('multer'); let upload = (req, res, next) => next(); const routes = { 'POST /other': [upload, 'OtherController.run'], 'POST /u': 'UpController.run' }; upload = multer({ dest: '/tmp' }).array('f'); module.exports.routes = routes",
            'api/controllers/OtherController.js': "const { exec } = require('child_process'); module.exports = { run: (req, res) => { exec(req.files[0].originalname); return res.ok() } }",
            'api/controllers/UpController.js': "const { exec } = require('child_process'); module.exports = { run: (req, res) => { exec(req.files[0].originalname); return res.ok() } }",
          },
          expected: 0,
          byController: {},
        },
        {
          label: 'direct export keeps genuine upload after later reassignment to fake',
          files: {
            'config/routes.js': "const multer = require('multer'); let upload = multer({ dest: '/tmp' }).array('f'); module.exports.routes = { 'POST /other': [upload, 'OtherController.run'], 'POST /u': 'UpController.run' }; upload = (req, res, next) => next()",
            'api/controllers/OtherController.js': "const { exec } = require('child_process'); module.exports = { run: (req, res) => { exec(req.files[0].originalname); return res.ok() } }",
            'api/controllers/UpController.js': "const { exec } = require('child_process'); module.exports = { run: (req, res) => { exec(req.files[0].originalname); return res.ok() } }",
          },
          expected: 2,
          byController: { 'OtherController.js': 2 },
        },
        {
          label: 'direct export keeps fake upload negative after later reassignment to genuine',
          files: {
            'config/routes.js': "const multer = require('multer'); let upload = (req, res, next) => next(); module.exports.routes = { 'POST /other': [upload, 'OtherController.run'], 'POST /u': 'UpController.run' }; upload = multer({ dest: '/tmp' }).array('f')",
            'api/controllers/OtherController.js': "const { exec } = require('child_process'); module.exports = { run: (req, res) => { exec(req.files[0].originalname); return res.ok() } }",
            'api/controllers/UpController.js': "const { exec } = require('child_process'); module.exports = { run: (req, res) => { exec(req.files[0].originalname); return res.ok() } }",
          },
          expected: 0,
          byController: {},
        },
      ]
      for (const mc of multerCases) {
        const res = await runSailsInline(mc.files)
        assert.strictEqual(res.findings.length, mc.expected, `Multer case failed: ${mc.label}`)
        const countsByFile: Record<string, number> = {}
        for (const r of res.sarif?.runs?.[0]?.results || []) {
          const uri = String(r?.locations?.[0]?.physicalLocation?.artifactLocation?.uri || '').replace(/\\/g, '/')
          const base = uri.split('/').pop() || uri
          countsByFile[base] = (countsByFile[base] || 0) + 1
        }
        assert.deepStrictEqual(countsByFile, mc.byController, `Multer attribution failed: ${mc.label}`)
      }

      const exprs = [
        ...SAILS_CORE_REQ_SOURCE_PREFIXES.map((p) => (p === 'ips' ? 'req.ips[0]' : `req.${p}.cmd`)),
        "req.headers['x-cmd']",
        "req['query'].k",
        "req.param('p')",
        'req.allParams().p',
        "req.get('x-h')",
        "req.header('x-h')",
      ]
      for (const expr of exprs) {
        const res = await runSailsInline({
          'config/routes.js': "module.exports.routes = { 'GET /m': 'MatrixController.run' }",
          'api/controllers/MatrixController.js': [
            "const { exec } = require('child_process')",
            `module.exports = { run: (req, res) => { const v = ${expr}; exec(v); return res.ok() } }`,
          ].join('\n'),
        })
        assert.strictEqual(res.findings.length, 2, `Expected 2 findings for ${expr}`)
      }
    })

    it('asserts exact relative app-root URI for monorepo isolation and 4-coord spans for same-line handlers', async () => {
      const mono = await runSailsInline({
        'app-a/config/routes.js': "module.exports.routes = { 'GET /a': 'AlphaController.go' }",
        'app-a/api/controllers/AlphaController.js': "const { exec } = require('child_process'); module.exports = { go: (req, res) => { exec(req.query.a); return res.ok() } }",
        'app-b/config/routes.js': "module.exports.routes = { 'GET /other': '/home' }",
        'app-b/api/controllers/AlphaController.js': "const { exec } = require('child_process'); module.exports = { go: (req, res) => { exec(req.query.b); return res.ok() } }",
      })
      assert.strictEqual(mono.entryPoints.length, 1)
      assert.strictEqual(mono.findings.length, 2)
      const uri = String(mono.sarif?.runs?.[0]?.results?.[0]?.locations?.[0]?.physicalLocation?.artifactLocation?.uri || '').replace(/\\/g, '/')
      assert.ok(uri.endsWith('app-a/api/controllers/AlphaController.js'), `Unexpected URI: ${uri}`)

      const sameLine = await runSailsInline({
        'config/routes.js': "module.exports.routes = { 'GET /a': 'MultiController.a', 'GET /b': 'MultiController.b' }",
        'api/controllers/MultiController.js': [
          "const { exec } = require('child_process')",
          "module.exports = { a: (req, res) => { exec(req.query.x); return res.ok() }, b: (req, res) => { exec(req.param('y')); return res.ok() } }",
        ].join('\n'),
      })
      assert.strictEqual(sameLine.findings.length, 4)
      const regions = (sameLine.sarif?.runs?.[0]?.results || []).map((r: any) => {
        const reg = r?.locations?.[0]?.physicalLocation?.region
        return `${reg?.startLine}:${reg?.startColumn}-${reg?.endLine}:${reg?.endColumn}`
      })
      assert.strictEqual(new Set(regions).size, 2)
    })

    it('produces zero false positives on negative-app, non-sails-app, and non-sails-decoy', async () => {
      const negRes = await runAnalysisOnDir(path.join(SAILS_FIXTURE_DIR, 'negative-app'))
      assert.deepStrictEqual(negRes.entryPoints.map((e: any) => e.functionName).sort(), ['safe-action', 'safe/index'])
      assert.strictEqual(negRes.findings.length, 0)

      const nonSailsRes = await runAnalysisOnDir(path.join(SAILS_FIXTURE_DIR, 'non-sails-app'))
      assert.strictEqual(nonSailsRes.entryPoints.length, 0)
      assert.strictEqual(nonSailsRes.findings.length, 0)

      const decoyRes = await runAnalysisOnDir(path.join(SAILS_FIXTURE_DIR, 'non-sails-decoy'))
      assert.strictEqual(decoyRes.entryPoints.length, 0)
      assert.strictEqual(decoyRes.findings.length, 0)
    })

    it('serializes disk SARIF via outputFindings and preserves Express isolation', async () => {
      const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-sails-sarif-'))
      try {
        const res = await runSailsInline(
          {
            'config/routes.js': "module.exports.routes = { 'GET /run': 'RunController.execCmd' }",
            'api/controllers/RunController.js': [
              "const { exec } = require('child_process')",
              'module.exports = {',
              '  execCmd: async function (req, res) {',
              "    const cmd = req.param('cmd')",
              '    exec(cmd)',
              '    return res.ok()',
              '  },',
              '}',
            ].join('\n'),
          },
          { reportDir }
        )
        assert.strictEqual(res.findings.length, 2)
        new TaintOutputStrategy().outputFindings(res.resultManager, 'sails-report.sarif.json', Config, null)
        const diskSarif = JSON.parse(fs.readFileSync(path.join(reportDir, 'sails-report.sarif.json'), 'utf8'))
        const results = diskSarif?.runs?.[0]?.results || []
        assert.strictEqual(results.length, 2)
        assert.deepStrictEqual(summarizeSarif(results), expandExecPairs([{ src: 4, sink: 5, uriSuffix: 'RunController.js' }]))
      } finally {
        fs.rmSync(reportDir, { recursive: true, force: true })
      }

      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-sails-express-iso-'))
      try {
        const cfgFile = path.join(tmpDir, 'express-rules.json')
        const baseRules = JSON.parse(fs.readFileSync(RULE_CONFIG_JS, 'utf8'))
        fs.writeFileSync(
          cfgFile,
          JSON.stringify([{ ...baseRules[0], entrypoints: [{ filePath: 'express-app.js', functionName: 'handle', attribute: 'HTTP' }] }], null, 2),
          'utf8'
        )
        fs.writeFileSync(
          path.join(tmpDir, 'express-app.js'),
          "const { exec } = require('child_process')\nfunction handle(req, res) { exec(req.query.cmd); res.send('ok') }\nmodule.exports = { handle }",
          'utf8'
        )
        const { findings } = await runAnalysisOnDir(tmpDir, {
          checkerIds: [],
          checkerPackIds: ['taint-flow-express'],
          ruleConfigFile: cfgFile,
          entryPointMode: 'ONLY_CUSTOM',
        })
        assert.strictEqual(findings.length, 2)
        assert.strictEqual(findings.every((f: any) => f.type === 'taint_flow_express_input' && f.kind === 'EXPRESS_INPUT'), true)
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true })
      }
    })
  })
})
