import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

const Parser = require('../../src/engine/parser/parser') as {
  parseSingleFile: (file: string, options: { language: string; uastSDKPath: string }) => Record<string, unknown>
}
const Config = require('../../src/config') as {
  entryPointAndSourceAtSameTime: boolean
  pythonFunctionToolCollectorEnabled?: boolean
  pythonFunctionToolDecorators?: string[]
  maindir: string
  maindirPrefix: string
  entryPointMode: string
}
const { findMcpEntryPointAndSource, collectInvalidatedMcpDecoratorTargets } = require('../../src/engine/analyzer/python/mcp/entrypoint-collector/mcp-default-entrypoint') as {
  findMcpEntryPointAndSource: (filenameAstObj: Record<string, unknown>, dir: string) => {
    mcpEntryPointArray: EntryPointRecord[]
    mcpEntryPointSourceArray: SourceRecord[]
  }
  collectInvalidatedMcpDecoratorTargets: (filenameAstObj: Record<string, unknown>, dir: string) => Map<string, Set<string>>
}
const { findFunctionToolEntryPointAndSource } = require('../../src/engine/analyzer/python/common/entrypoint-collector/function-tool-entrypoint') as {
  findFunctionToolEntryPointAndSource: (
    filenameAstObj: Record<string, unknown>,
    dir: string,
    invalidatedMcpTargets?: Map<string, Set<string>>,
  ) => {
    functionToolEntryPointArray: EntryPointRecord[]
    functionToolEntryPointSourceArray: SourceRecord[]
  }
}
const { findSourceOfFuncParam } = require('../../src/engine/analyzer/python/common/entrypoint-collector/python-entrypoint-source') as {
  findSourceOfFuncParam: (
    fileName: string,
    funcName: string,
    funcAst: Record<string, unknown>,
    paramIndexArray?: number[],
  ) => SourceRecord[]
}
const {
  buildFclosIndex,
  lookupFclos,
  selectMatchingFclosForEntryPoint,
  deduplicateEntryPoints,
  deduplicateSources,
} = require('../../src/engine/analyzer/python/common/entrypoint-collector/python-entrypoint') as {
  buildFclosIndex: (
    moduleManager: unknown,
    dir: string,
    extractRelativePath: (filePath: string | null | undefined, root: string) => string | null,
  ) => Map<string, unknown[]>
  lookupFclos: (
    fclosIndex: Map<string, unknown[]>,
    filePath: string | null | undefined,
    functionName: string | null | undefined,
  ) => unknown[] | undefined
  selectMatchingFclosForEntryPoint: (valFuncs: FclosLike[], entryPoint: EntryPointRecord) => FclosLike[]
  deduplicateEntryPoints: (entryPoints: EntryPointRecord[]) => EntryPointRecord[]
  deduplicateSources: (sources: SourceRecord[], dir: string) => SourceRecord[]
}
const { extractRelativePath } = require('../../src/util/file-util') as {
  extractRelativePath: (fullPath: string, dir: string) => string | null
}
const { execute } = require('../../src/interface/starter') as {
  execute: (context: unknown, args: string[], printer: (...args: unknown[]) => void) => Promise<unknown>
}
const { recordFindingStr } = require('../test-utils') as {
  recordFindingStr: () => { clearResult: () => void; printAndAppend: (...args: unknown[]) => void }
}
const PythonDefaultTaintChecker = require('../../src/checker/taint/python/python-default-taint-checker') as new (
  resultManager: unknown,
) => {
  prepareEntryPoints: (analyzer: unknown, dir: string, moduleManager: unknown, fileManager: unknown) => void
  entryPoints: Array<{ functionName?: string; entryPointSymVal?: FclosLike }>
  checkerRuleConfigContent: Record<string, unknown>
}
const PythonCallchainChecker = require('../../src/checker/callchain/python/python-callchain-checker') as new (
  resultManager: unknown,
) => {
  prepareEntryPoints: (analyzer: unknown, dir: string, moduleManager: unknown, fileManager: unknown) => void
  entryPoints: Array<{ functionName?: string; entryPointSymVal?: FclosLike }>
  checkerRuleConfigContent: Record<string, unknown>
}

type EntryPointRecord = {
  filePath?: string
  functionName?: string
  attribute?: string
  funcLocStart?: number
  funcLocEnd?: number
  skipDecorators?: boolean
}

type SourceRecord = {
  path?: string
  kind?: string
  attribute?: string
  scopeFunc?: string
  scopeFile?: string
  locStart?: number
  locEnd?: number
}

type FclosLike = {
  vtype?: string
  parent?: { tag: string }
  ast?: {
    node?: {
      id?: { name?: string }
      loc?: { start?: { line?: number }; end?: { line?: number }; sourcefile?: string }
    }
    fdef?: { loc?: { start?: { line?: number }; end?: { line?: number } } }
  }
  overloaded?: Array<{ loc?: { start?: { line?: number }; end?: { line?: number } } }>
}

type SarifLocation = {
  physicalLocation?: {
    artifactLocation?: { uri?: string }
    region?: { startLine?: number; snippet?: { text?: string } }
  }
}

type SarifResult = {
  ruleId?: string
  rule?: { id?: string }
  ruleIndex?: number
  message?: { text?: string }
  entrypoint?: {
    filePath?: string
    functionName?: string
    attribute?: string
    type?: string
  }
  locations?: SarifLocation[]
  codeFlows?: Array<{
    threadFlows?: Array<{
      locations?: Array<{ location?: SarifLocation & { message?: { text?: string } } }>
    }>
  }>
}

type ExpectedFindingSpec = {
  fn: string
  attr: 'MCPTool' | 'FunctionTool'
  file: string
  sourceLine: number
  sinkLine: number
}

const REPO_ROOT = path.resolve(__dirname, '../..')
const FIXTURE_DIR = path.join(__dirname, 'mcp-function-tool-cases')
const MCP_FIXTURE = path.join(FIXTURE_DIR, 'mcp_tools.py')
const SHIM_FIXTURE = path.join(FIXTURE_DIR, 'bare_decorator_shim.py')
const FT_FIXTURE = path.join(FIXTURE_DIR, 'function_tools.py')
const SUBSCRIPT_FIXTURE = path.join(FIXTURE_DIR, 'subscript_deco.py')
const MATRIX_FIXTURE = path.join(FIXTURE_DIR, 'binding_and_matrix.py')
const OTHER_MOD_FIXTURE = path.join(FIXTURE_DIR, 'other_module.py')
const CROSS_INVALID_FIXTURE = path.join(FIXTURE_DIR, 'receiver_cross_invalid.py')
const LIFECYCLE_FIXTURE = path.join(FIXTURE_DIR, 'receiver_lifecycle_edge_cases.py')
const R5_FIXTURE = path.join(FIXTURE_DIR, 'r5_edge_cases.py')
const R6_FIXTURE = path.join(FIXTURE_DIR, 'r6_edge_cases.py')
const R7_FIXTURE = path.join(FIXTURE_DIR, 'r7_edge_cases.py')
const R8_FIXTURE = path.join(FIXTURE_DIR, 'r8_edge_cases.py')
const R9_FIXTURE = path.join(FIXTURE_DIR, 'r9_edge_cases.py')
const R10_FIXTURE = path.join(FIXTURE_DIR, 'r10_edge_cases.py')
const R11_FIXTURE = path.join(FIXTURE_DIR, 'r11_nested_return_cases.py')
const UAST4PY_PATH = process.env.UAST4PY_PATH || path.join(REPO_ROOT, 'deps/uast4py/uast4py')

function parseFixture(filePath: string): Record<string, unknown> {
  return Parser.parseSingleFile(filePath, {
    language: 'python',
    uastSDKPath: UAST4PY_PATH,
  })
}

function makeNullProtoNode(props: Record<string, unknown>): Record<string, unknown> {
  const node = Object.create(null) as Record<string, unknown>
  Object.assign(node, props)
  return node
}

function sourcePathsFor(sources: SourceRecord[], fn: string): string[] {
  return sources.filter((s) => s.scopeFunc === fn).map((s) => s.path || '')
}

function normalizeUriBase(uri: string | undefined): string {
  if (!uri) {
    return ''
  }
  return path.basename(uri.replace(/\\/g, '/'))
}

function multisetKey(spec: ExpectedFindingSpec): string {
  return `${spec.file}::${spec.fn}::${spec.attr}::${spec.sourceLine}::${spec.sinkLine}`
}

describe('Python MCP and FunctionTool entrypoint collectors', function () {
  this.timeout(60000)

  describe('mcp-default-entrypoint', () => {
    it('collects official FastMCP/Server tools and bare shim tools while excluding decoys', () => {
      const mcpAst = parseFixture(MCP_FIXTURE)
      const mcpRes = findMcpEntryPointAndSource({ [MCP_FIXTURE]: mcpAst }, FIXTURE_DIR)
      const mcpNames = mcpRes.mcpEntryPointArray.map((ep) => ep.functionName)
      const expectedOfficial = [
        'sync_mcp_tool',
        'async_mcp_tool',
        'call_tool_official',
        'chained_self_mcp_tool',
        'chained_app_server_call_tool',
        'dup_mcp_tool',
        'nested_mcp_tool',
        'method_mcp_tool',
        'cls_mcp_tool',
        'cond_mcp_tool',
        'try_mcp_tool',
        'except_mcp_tool',
        'finally_mcp_tool',
      ]

      for (const fn of expectedOfficial) {
        assert.strictEqual(mcpNames.filter((n) => n === fn).length, 1, `expected 1 MCPTool for ${fn}`)
      }
      assert.ok(!mcpNames.includes('helper_fn'))
      assert.ok(!mcpNames.includes('plain_static'))
      assert.ok(!mcpNames.includes('unrelated_call_tool_decoy'))
      assert.strictEqual(mcpRes.mcpEntryPointArray.length, expectedOfficial.length)

      for (const ep of mcpRes.mcpEntryPointArray) {
        assert.strictEqual(ep.attribute, 'MCPTool')
        assert.strictEqual(ep.filePath, '/mcp_tools.py')
        assert.strictEqual(ep.skipDecorators, true)
      }
      assert.deepStrictEqual(sourcePathsFor(mcpRes.mcpEntryPointSourceArray, 'dup_mcp_tool'), ['cmd'])
      assert.deepStrictEqual(sourcePathsFor(mcpRes.mcpEntryPointSourceArray, 'method_mcp_tool'), ['cmd'])
      assert.deepStrictEqual(sourcePathsFor(mcpRes.mcpEntryPointSourceArray, 'cls_mcp_tool'), ['cmd'])

      const shimAst = parseFixture(SHIM_FIXTURE)
      const shimRes = findMcpEntryPointAndSource({ [SHIM_FIXTURE]: shimAst }, FIXTURE_DIR)
      assert.deepStrictEqual(
        shimRes.mcpEntryPointArray.map((ep) => ep.functionName),
        ['bare_mcp_tool', 'call_tool_bare', 'chained_bare_tool', 'dup_bare_mcp_tool'],
      )
    })

    it('tracks imported MCP bindings, receiver matrix, and staticmethod(self)', () => {
      const ast = parseFixture(MATRIX_FIXTURE)
      const { mcpEntryPointArray, mcpEntryPointSourceArray } = findMcpEntryPointAndSource(
        { [MATRIX_FIXTURE]: ast },
        FIXTURE_DIR,
      )

      const names = mcpEntryPointArray.map((ep) => ep.functionName)
      assert.ok(names.includes('bound_fastmcp_tool'))
      assert.ok(names.includes('bound_lowlevel_tool'))
      assert.ok(names.includes('bound_module_alias_tool'))
      assert.ok(!names.includes('rebound_receiver_decoy'))

      assert.deepStrictEqual(sourcePathsFor(mcpEntryPointSourceArray, 'plain_fn'), ['cmd'])
      assert.deepStrictEqual(sourcePathsFor(mcpEntryPointSourceArray, 'inst_method'), ['cmd'])
      assert.deepStrictEqual(sourcePathsFor(mcpEntryPointSourceArray, 'cls_method'), ['cmd'])
      assert.deepStrictEqual(sourcePathsFor(mcpEntryPointSourceArray, 'cls_only'), [])
      assert.deepStrictEqual(sourcePathsFor(mcpEntryPointSourceArray, 'static_cmd'), ['cmd'])
      assert.deepStrictEqual(sourcePathsFor(mcpEntryPointSourceArray, 'static_cls'), ['cls'])
      // Note: real uast4py strips a parameter named 'self' even on @staticmethod def static_self(self).
      assert.deepStrictEqual(sourcePathsFor(mcpEntryPointSourceArray, 'static_self'), [])
      assert.deepStrictEqual(sourcePathsFor(mcpEntryPointSourceArray, 'static_empty'), [])

      // Verify @staticmethod(self) IS preserved when parser retains 'self'
      const retainedStaticSelfAst = {
        body: [
          {
            type: 'ClassDefinition',
            id: { name: 'Srv' },
            body: [
              {
                type: 'FunctionDefinition',
                id: { name: 'static_retained_self' },
                parameters: [{ type: 'VariableDeclaration', id: { type: 'Identifier', name: 'self' } }],
                _meta: {
                  decorators: [
                    { type: 'Identifier', name: 'staticmethod' },
                    {
                      type: 'MemberAccess',
                      computed: false,
                      object: { type: 'Identifier', name: 'mcp' },
                      property: { type: 'Identifier', name: 'tool', loc: { start: null, end: null, sourcefile: null } },
                    },
                  ],
                },
                loc: { start: { line: 10 }, end: { line: 12 } },
              },
            ],
          },
        ],
      }
      const syntheticStatic = findMcpEntryPointAndSource({ '/repo/s.py': retainedStaticSelfAst }, '/repo')
      assert.deepStrictEqual(sourcePathsFor(syntheticStatic.mcpEntryPointSourceArray, 'static_retained_self'), ['self'])
    })

    it('handles receiver lifecycle: Sequence, shadowing, scoped MemberAccess factories, may-reachability branches, and overwrites', () => {
      const ast = parseFixture(LIFECYCLE_FIXTURE)
      const res = findMcpEntryPointAndSource({ [LIFECYCLE_FIXTURE]: ast }, FIXTURE_DIR)
      const names = res.mcpEntryPointArray.map((ep) => ep.functionName)

      // Positive expectations
      assert.ok(names.includes('chained_seq_a'), 'Sequence assignment chain_a must bind FastMCP')
      assert.ok(names.includes('chained_seq_b'), 'Sequence assignment chain_b must bind FastMCP')
      assert.ok(names.includes('scope_a_tool'), 'ScopeA.init() -> cls.make(outer_srv) must bind scope_a_tool')
      assert.ok(names.includes('if_branch_may_mcp_a'), 'may-reachability must accept when then branch binds MCP')
      assert.ok(names.includes('if_branch_may_mcp_b'), 'may-reachability must accept when else branch binds MCP')
      assert.ok(names.includes('direct_ctor_arg_tool'), 'direct constructor argument must forward MCP binding')
      assert.ok(names.includes('kw_arg_tool'), 'keyword argument must forward MCP binding')
      assert.ok(names.includes('init_call_tool'), 'call inside assignment initializer must forward MCP binding')
      assert.ok(names.includes('multi_call_mcp_first_tool'), 'MCP call followed by non-MCP call must stay reachable')
      assert.ok(names.includes('multi_call_mcp_second_tool'), 'non-MCP call followed by MCP call must stay reachable')

      // Negative expectations
      assert.ok(!names.includes('shadowed_param_decoy'), 'parameter shadowing outer receiver must invalidate')
      assert.ok(!names.includes('scope_b_decoy'), 'ScopeB.init() -> LocalRegistry must not inherit ScopeA binding')
      assert.ok(!names.includes('if_branch_both_bad_decoy'), 'all branches non-MCP must invalidate')
      assert.ok(!names.includes('reassigned_fm_decoy'), 'reassigned import alias fm must invalidate')
      assert.ok(!names.includes('overwritten_root_decoy'), 'overwritten fastmcp root must not fall back textually')
      assert.ok(!names.includes('class_overwrite_decoy'), 'class definition overwriting receiver must invalidate')
      assert.ok(!names.includes('reassigned_ctor_decoy'), 'reassigned FastMCP ctor must invalidate')
      assert.ok(!names.includes('local_reassigned_decoy'), 'local reassignment inside factory overrides forwarded MCP')

      // Unrelated import replacing a constructor alias must invalidate it
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-imp-override-'))
      const tmpFile = path.join(tmpDir, 'imp.py')
      try {
        fs.writeFileSync(
          tmpFile,
          [
            'from mcp.server.fastmcp import FastMCP',
            'from other_pkg import FastMCP',
            'bad = FastMCP("x")',
            '@bad.tool()',
            'def replaced_import_decoy(cmd):',
            '    return cmd',
          ].join('\n'),
        )
        const impRes = findMcpEntryPointAndSource({ [tmpFile]: parseFixture(tmpFile) }, tmpDir)
        assert.deepStrictEqual(impRes.mcpEntryPointArray, [])
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true })
      }
    })

    it('rejects real uast4py subscript decorators including UTF-8 non-ASCII source lines', () => {
      const subAst = parseFixture(SUBSCRIPT_FIXTURE)
      assert.deepStrictEqual(findMcpEntryPointAndSource({ [SUBSCRIPT_FIXTURE]: subAst }, FIXTURE_DIR).mcpEntryPointArray, [])

      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-utf8-sub-'))
      const tmpFile = path.join(tmpDir, 'utf8.py')
      try {
        fs.writeFileSync(
          tmpFile,
          [
            'from mcp.server.fastmcp import FastMCP',
            '中文变量 = {"tool": lambda fn: fn}',
            '@中文变量[tool]',
            'def utf8_sub_decoy(cmd):',
            '    return cmd',
          ].join('\n'),
          'utf8',
        )
        const res = findMcpEntryPointAndSource({ [tmpFile]: parseFixture(tmpFile) }, tmpDir)
        assert.deepStrictEqual(res.mcpEntryPointArray, [])
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true })
      }
    })

    it('handles null-prototype nodes, self/indirect cycles, cyclic calls, and excessive depth safely', () => {
      const bareDecorator = makeNullProtoNode({
        type: 'MemberAccess',
        computed: false,
        object: makeNullProtoNode({ type: 'Identifier', name: 'mcp' }),
        property: makeNullProtoNode({ type: 'Identifier', name: 'tool' }),
      })
      const cyclicCall = makeNullProtoNode({ type: 'CallExpression' })
      cyclicCall.callee = cyclicCall

      const validFn = makeNullProtoNode({
        type: 'FunctionDefinition',
        id: makeNullProtoNode({ name: 'null_proto_tool' }),
        parameters: [],
        _meta: makeNullProtoNode({ decorators: [bareDecorator] }),
        loc: { start: { line: 1 }, end: { line: 2 } },
      })
      const afterBadDecoFn = makeNullProtoNode({
        type: 'FunctionDefinition',
        id: makeNullProtoNode({ name: 'after_cyclic_deco' }),
        parameters: [],
        _meta: makeNullProtoNode({ decorators: [cyclicCall, bareDecorator] }),
        loc: { start: { line: 3 }, end: { line: 4 } },
      })

      const indirectA: unknown[] = []
      const indirectB: unknown[] = [indirectA]
      indirectA.push(indirectB)

      let deepNode: Record<string, unknown> = {
        type: 'FunctionDefinition',
        id: { name: 'too_deep' },
        parameters: [],
        _meta: { decorators: [bareDecorator] },
        loc: { start: { line: 50 }, end: { line: 51 } },
      }
      for (let i = 0; i < 80; i++) {
        deepNode = { type: 'ScopedStatement', body: [deepNode] }
      }

      const selfCyclicArray: unknown[] = []
      selfCyclicArray.push(selfCyclicArray, indirectA, deepNode, validFn, afterBadDecoFn)

      const astMap = makeNullProtoNode({ 'C:/proj/sub/mcp.py': { body: selfCyclicArray } })
      const { mcpEntryPointArray } = findMcpEntryPointAndSource(astMap, 'C:\\proj')
      assert.deepStrictEqual(
        mcpEntryPointArray.map((ep) => ep.functionName),
        ['null_proto_tool', 'after_cyclic_deco'],
      )
      assert.strictEqual(mcpEntryPointArray[0].filePath, '/sub/mcp.py')
    })

    it('handles try intermediate throw snapshots, point-in-time factory forwarding, classmethod offset, and prefix invalidation', () => {
      const ast = parseFixture(R5_FIXTURE)
      const res = findMcpEntryPointAndSource({ [R5_FIXTURE]: ast }, FIXTURE_DIR)
      const names = res.mcpEntryPointArray.map((ep) => ep.functionName)

      // P1-1: TryStatement intermediate exception snapshots
      assert.ok(names.includes('try_ex_mcp'), 'MCP before throwing call must reach except handler')
      assert.ok(names.includes('try_fin_mcp'), 'MCP before throwing call must reach finally block')
      assert.ok(names.includes('try_cond_ex_mcp'), 'conditional MCP before throw must reach except handler')
      assert.ok(!names.includes('try_all_bad_ex_decoy'), 'all non-MCP bindings in try must not match')
      assert.ok(!names.includes('try_unreachable_ex_decoy'), 'deterministic non-throwing assignment skips unreachable except')

      // P1-2: Point-in-time factory forwarding, intermediate lexical shadow, and @classmethod offset
      assert.ok(!names.includes('factory_before_decoy'), 'unconditional reassignment before decorator must reject')
      assert.ok(names.includes('factory_after_tool'), 'reassignment after decorator must keep forwarded binding')
      assert.ok(names.includes('factory_cond_tool'), 'conditional reassignment before decorator keeps may-reachability')
      assert.ok(!names.includes('factory_both_bad_decoy'), 'both branches overwriting param must reject')
      assert.ok(!names.includes('nested_param_shadow_decoy'), 'intermediate nested parameter shadow must block outer forwarding')
      assert.ok(names.includes('classmethod_factory_tool'), 'bound @classmethod make(cls, reg) must shift positional arg offset')

      // P1-3: Prefix invalidation when replacing receiver root
      assert.ok(!names.includes('stale_receiver_decoy'), 'replacing holder must invalidate stale holder.registry')

      // Also verify root replacement invalidates well-known pair app.mcp, while later app.mcp = FastMCP() re-activates it
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-prefix-inv-'))
      const tmpFile = path.join(tmpDir, 'prefix.py')
      try {
        fs.writeFileSync(
          tmpFile,
          [
            'from mcp.server.fastmcp import FastMCP',
            'class OtherApp:',
            '    pass',
            'app = OtherApp()',
            'app.mcp = FastMCP("first")',
            'app = OtherApp()',
            '@app.mcp.tool()',
            'def stale_app_mcp_decoy(cmd):',
            '    return cmd',
            'app.mcp = FastMCP("second")',
            '@app.mcp.tool()',
            'def rebound_app_mcp_tool(cmd):',
            '    return cmd',
          ].join('\n'),
        )
        const prefixRes = findMcpEntryPointAndSource({ [tmpFile]: parseFixture(tmpFile) }, tmpDir)
        assert.deepStrictEqual(
          prefixRes.mcpEntryPointArray.map((ep) => ep.functionName),
          ['rebound_app_mcp_tool'],
        )
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true })
      }
    })

    it('separates normal vs uncaught try states, captures throwing if.test, suppresses unreachable default @mcp.tool(), and preserves explicit local MCP bindings', () => {
      const ast = parseFixture(R6_FIXTURE)
      const res = findMcpEntryPointAndSource({ [R6_FIXTURE]: ast }, FIXTURE_DIR)
      const names = res.mcpEntryPointArray.map((ep) => ep.functionName)

      // P1-1: Try/finally separation, throwing if.test, and unreachable default suppression
      assert.ok(!names.includes('after_try_decoy'), 'uncaught exception must not pollute normal continuation after try/except')
      assert.ok(names.includes('condition_exception_tool'), 'throwing IfStatement.test must snapshot binding for except')
      assert.ok(!names.includes('inner_fin_replaced_decoy'), 'inner finally replacement must clean outer uncaught snapshot')
      assert.ok(!names.includes('unreachable_default_tool'), 'unreachable except handler must be skipped by MCP collector')

      const invTargets = collectInvalidatedMcpDecoratorTargets({ [R6_FIXTURE]: ast }, FIXTURE_DIR)
      const ftRes = findFunctionToolEntryPointAndSource({ [R6_FIXTURE]: ast }, FIXTURE_DIR, invTargets)
      const ftNames = ftRes.functionToolEntryPointArray.map((ep) => ep.functionName)
      assert.ok(!ftNames.includes('unreachable_default_tool'), 'unreachable default @mcp.tool() must be suppressed in FunctionTool too')

      // P1-2: Explicit local MCP binding and clean fresh factory parameter state
      assert.ok(names.includes('local_mcp_tool'), 'non-MCP factory arg must not erase explicit local FastMCP binding')
      assert.ok(names.includes('fresh_param_tool'), 'outer bodyInvalidated must not leak into fresh factory parameter')
    })

    it('treats ImportExpression, nested BinaryOperation calls, and explicit finalizer raises as throwing', () => {
      const ast = parseFixture(R7_FIXTURE)
      const res = findMcpEntryPointAndSource({ [R7_FIXTURE]: ast }, FIXTURE_DIR)
      assert.deepStrictEqual(
        res.mcpEntryPointArray.map((ep) => ep.functionName),
        ['fallback_tool', 'comparison_fallback', 'finalizer_exception_tool'],
      )
    })

    it('captures implicit finalizer calls, consumes catch-all exceptions, and skips terminated code after try/finally return', () => {
      const ast = parseFixture(R8_FIXTURE)
      const res = findMcpEntryPointAndSource({ [R8_FIXTURE]: ast }, FIXTURE_DIR)
      assert.deepStrictEqual(
        res.mcpEntryPointArray.map((ep) => ep.functionName),
        ['implicit_finalizer_tool'],
      )

      const invTargets = collectInvalidatedMcpDecoratorTargets({ [R8_FIXTURE]: ast }, FIXTURE_DIR)
      const ftRes = findFunctionToolEntryPointAndSource({ [R8_FIXTURE]: ast }, FIXTURE_DIR, invTargets)
      const ftNames = ftRes.functionToolEntryPointArray.map((ep) => ep.functionName)
      assert.ok(!ftNames.includes('consumed_exception_decoy'), 'catch-all consumed exception must stay suppressed in FunctionTool')
      assert.ok(!ftNames.includes('unreachable_after_return'), 'code after returning try/finally must stay suppressed in FunctionTool')
    })

    it('propagates finally termination, swallows pending exceptions on finally return, and preserves terminating handler bindings in finally', () => {
      const ast = parseFixture(R9_FIXTURE)
      const res = findMcpEntryPointAndSource({ [R9_FIXTURE]: ast }, FIXTURE_DIR)
      assert.deepStrictEqual(
        res.mcpEntryPointArray.map((ep) => ep.functionName),
        ['handler_return_finally_tool', 'handler_raise_finally_tool'],
      )

      const invTargets = collectInvalidatedMcpDecoratorTargets({ [R9_FIXTURE]: ast }, FIXTURE_DIR)
      const ftRes = findFunctionToolEntryPointAndSource({ [R9_FIXTURE]: ast }, FIXTURE_DIR, invTargets)
      const ftNames = ftRes.functionToolEntryPointArray.map((ep) => ep.functionName)
      assert.ok(!ftNames.includes('unreachable_after_finally_return'), 'code after finally return must stay suppressed in FunctionTool')
      assert.ok(!ftNames.includes('swallowed_exception_decoy'), 'finally-swallowed exception must stay suppressed in FunctionTool')
    })

    it('filters terminated if branches in both orders and excludes consumed localSnapshots on catch-all finally', () => {
      const ast = parseFixture(R10_FIXTURE)
      const res = findMcpEntryPointAndSource({ [R10_FIXTURE]: ast }, FIXTURE_DIR)
      assert.deepStrictEqual(res.mcpEntryPointArray, [])
    })

    it('forwards earlyExitSnapshots across nested try boundaries while applying inner finally cleanup', () => {
      const ast = parseFixture(R11_FIXTURE)
      const res = findMcpEntryPointAndSource({ [R11_FIXTURE]: ast }, FIXTURE_DIR)
      assert.deepStrictEqual(
        res.mcpEntryPointArray.map((ep) => ep.functionName),
        [
          'nested_return_tool',
          'nested_return_no_finalizer',
          'nested_handler_return_tool',
          'unconditional_return_preserved_tool',
        ],
      )
    })
  })

  describe('function-tool-entrypoint', () => {
    it('collects FunctionTool handlers, preserves default @app.tool, and suppresses invalidated MCP receivers', () => {
      const ast = parseFixture(FT_FIXTURE)
      const invForFt = collectInvalidatedMcpDecoratorTargets({ [FT_FIXTURE]: ast }, FIXTURE_DIR)
      const res = findFunctionToolEntryPointAndSource({ [FT_FIXTURE]: ast }, FIXTURE_DIR, invForFt)
      const names = res.functionToolEntryPointArray.map((ep) => ep.functionName)
      assert.deepStrictEqual(names, [
        'ft_override',
        'ft_self_mcp',
        'ft_dup',
        'nested_ft',
        'method_ft',
        'app_tool_default',
        'app_tool_bare',
      ])
      for (const ep of res.functionToolEntryPointArray) {
        assert.strictEqual(ep.attribute, 'FunctionTool')
        assert.strictEqual(ep.skipDecorators, true)
      }

      // Cross-collector invalidation on default decorators
      const crossAst = parseFixture(CROSS_INVALID_FIXTURE)
      const invTargets = collectInvalidatedMcpDecoratorTargets({ [CROSS_INVALID_FIXTURE]: crossAst }, FIXTURE_DIR)
      const suppressed = findFunctionToolEntryPointAndSource({ [CROSS_INVALID_FIXTURE]: crossAst }, FIXTURE_DIR, invTargets)
      assert.deepStrictEqual(suppressed.functionToolEntryPointArray, [])

      // Explicit custom pythonFunctionToolDecorators overrides default invalidation suppression
      const prevDecorators = Config.pythonFunctionToolDecorators
      try {
        Config.pythonFunctionToolDecorators = ['mcp.tool']
        const explicit = findFunctionToolEntryPointAndSource({ [CROSS_INVALID_FIXTURE]: crossAst }, FIXTURE_DIR, invTargets)
        assert.deepStrictEqual(
          explicit.functionToolEntryPointArray.map((ep) => ep.functionName),
          ['reassigned_mcp_cross_collector_decoy'],
        )
      } finally {
        Config.pythonFunctionToolDecorators = prevDecorators
      }
    })

    it('rejects real subscripts, enforces symmetric depth > 64 guard, and keeps shallow baseline', () => {
      const subAst = parseFixture(SUBSCRIPT_FIXTURE)
      assert.deepStrictEqual(
        findFunctionToolEntryPointAndSource({ [SUBSCRIPT_FIXTURE]: subAst }, FIXTURE_DIR).functionToolEntryPointArray,
        [],
      )

      const deco = { type: 'Identifier', name: 'function_tool' }
      const makeWrappedFn = (name: string, depth: number): Record<string, unknown> => {
        let node: Record<string, unknown> = {
          type: 'FunctionDefinition',
          id: { name },
          parameters: [],
          _meta: { decorators: [deco] },
          loc: { start: { line: depth + 1 }, end: { line: depth + 2 } },
        }
        for (let i = 0; i < depth; i++) {
          node = { type: 'ScopedStatement', body: [node] }
        }
        return node
      }
      const res = findFunctionToolEntryPointAndSource(
        { '/repo/d.py': { body: [makeWrappedFn('shallow_ok', 2), makeWrappedFn('too_deep_ft', 80)] } },
        '/repo',
      )
      assert.deepStrictEqual(
        res.functionToolEntryPointArray.map((ep) => ep.functionName),
        ['shallow_ok'],
      )
    })

    it('normalizes Windows, mixed, repeated, trailing, relative, and prefix-collision paths and respects runtime flags', () => {
      const ast = parseFixture(FT_FIXTURE)
      const cases: Array<{ filename: string; dir: string; expected: string }> = [
        { filename: 'C:/proj/sub/function_tools.py', dir: 'C:\\proj', expected: '/sub/function_tools.py' },
        { filename: 'C:\\proj\\sub\\function_tools.py', dir: 'C:/proj/', expected: '/sub/function_tools.py' },
        { filename: 'C:\\proj\\\\sub\\\\function_tools.py', dir: 'C:\\proj\\', expected: '/sub/function_tools.py' },
        { filename: 'c:/proj/function_tools.py', dir: 'C:\\proj', expected: '/function_tools.py' },
        { filename: 'sub/function_tools.py', dir: 'C:\\proj', expected: '/sub/function_tools.py' },
        { filename: '/project2/function_tools.py', dir: '/proj', expected: '/project2/function_tools.py' },
      ]
      for (const tc of cases) {
        const res = findFunctionToolEntryPointAndSource({ [tc.filename]: ast }, tc.dir)
        assert.ok(res.functionToolEntryPointArray.length > 0)
        for (const ep of res.functionToolEntryPointArray) {
          assert.strictEqual(ep.filePath, tc.expected)
        }
      }

      const prevEnabled = Config.pythonFunctionToolCollectorEnabled
      const prevSource = Config.entryPointAndSourceAtSameTime
      try {
        Config.pythonFunctionToolCollectorEnabled = false
        assert.strictEqual(findFunctionToolEntryPointAndSource({ [FT_FIXTURE]: ast }, FIXTURE_DIR).functionToolEntryPointArray.length, 0)
        Config.pythonFunctionToolCollectorEnabled = true
        Config.entryPointAndSourceAtSameTime = false
        const noSrc = findFunctionToolEntryPointAndSource({ [FT_FIXTURE]: ast }, FIXTURE_DIR)
        assert.ok(noSrc.functionToolEntryPointArray.length > 0)
        assert.strictEqual(noSrc.functionToolEntryPointSourceArray.length, 0)
      } finally {
        Config.pythonFunctionToolCollectorEnabled = prevEnabled
        Config.entryPointAndSourceAtSameTime = prevSource
      }
    })
  })

  describe('python-entrypoint-source hardening', () => {
    it('rejects non-array parameters, empty/whitespace names, and handles missing loc safely', () => {
      assert.deepStrictEqual(findSourceOfFuncParam('a.py', 'f', { parameters: null }), [])
      const out = findSourceOfFuncParam('a.py', 'f', {
        parameters: [
          null,
          { type: 'VariableDeclaration', id: { type: 'Identifier', name: '' } },
          { type: 'VariableDeclaration', id: { type: 'Identifier', name: '   ' } },
          { type: 'VariableDeclaration', id: { type: 'Identifier', name: 'cmd' } },
        ],
      })
      assert.strictEqual(out.length, 1)
      assert.strictEqual(out[0].path, 'cmd')
      assert.strictEqual(out[0].locStart, undefined)
    })
  })

  describe('restricted deduplication, sentinel keys, and shared overload selection', () => {
    it('deduplicates only MCPTool + FunctionTool overlaps and preserves HTTP, distinct lines, kinds, and missing locs', () => {
      const deduped = deduplicateEntryPoints([
        { filePath: '/a.py', functionName: 'run', attribute: 'HTTP', funcLocStart: 10, funcLocEnd: 12 },
        { filePath: '/a.py', functionName: 'run', attribute: 'FunctionTool', funcLocStart: 10, funcLocEnd: 12 },
        { filePath: '/a.py', functionName: 'run', attribute: 'MCPTool', funcLocStart: 10, funcLocEnd: 12 },
        { filePath: '/a.py', functionName: 'run', attribute: 'MCPTool', funcLocStart: 25, funcLocEnd: 27 },
        { filePath: '/a.py', functionName: 'run', attribute: 'MCPTool' },
        { filePath: '/a.py', functionName: 'run', attribute: 'FunctionTool' },
      ])
      assert.strictEqual(deduped.length, 5)
      assert.strictEqual(deduped[0].attribute, 'HTTP')
      assert.strictEqual(deduped[1].attribute, 'MCPTool')
      assert.strictEqual(deduped[1].funcLocStart, 10)
      assert.strictEqual(deduped[2].funcLocStart, 25)
      assert.strictEqual(deduped[3].funcLocStart, undefined)
      assert.strictEqual(deduped[4].funcLocStart, undefined)

      const dedupedSrcs = deduplicateSources(
        [
          { scopeFile: 'C:\\proj\\a.py', scopeFunc: 'run', kind: 'PYTHON_INPUT', attribute: 'MCPTool', path: 'cmd', locStart: 10, locEnd: 12 },
          { scopeFile: 'C:/proj/a.py', scopeFunc: 'run', kind: 'PYTHON_INPUT', attribute: 'MCPTool', path: 'cmd', locStart: 10, locEnd: 12 },
          { scopeFile: 'C:/proj/a.py', scopeFunc: 'run', kind: 'OTHER_KIND', attribute: 'HTTP', path: 'cmd', locStart: 10, locEnd: 12 },
          { scopeFile: 'C:/proj/a.py', scopeFunc: 'run', kind: 'PYTHON_INPUT', path: 'cmd' },
          { scopeFile: 'C:/proj/a.py', scopeFunc: 'run', kind: 'PYTHON_INPUT', path: 'cmd' },
        ],
        'C:\\proj',
      )
      assert.strictEqual(dedupedSrcs.length, 4)
    })

    it('preserves null, undefined, and empty-string sentinels even with default extractRelativePath', () => {
      const fNull = { vtype: 'fclos', ast: { node: { id: { name: 'fn' }, loc: { sourcefile: null } } } }
      const fUndef = { vtype: 'fclos', ast: { node: { id: { name: 'fn' }, loc: { sourcefile: undefined } } } }
      const fEmpty = { vtype: 'fclos', ast: { node: { id: { name: 'fn' }, loc: { sourcefile: '' } } } }
      const idx = buildFclosIndex({ _field: { a: fNull, b: fUndef, c: fEmpty } }, 'C:\\proj', extractRelativePath)

      assert.strictEqual(lookupFclos(idx, null, 'fn')?.length, 1)
      assert.strictEqual(lookupFclos(idx, undefined, 'fn')?.length, 1)
      assert.strictEqual(lookupFclos(idx, '', 'fn')?.length, 1)
    })

    it('selects and clones exact main/overload definitions across default-taint and callchain callers', () => {
      const parentObj = { tag: 'classA' }
      const mainDef = { id: { name: 'run' }, loc: { start: { line: 10 }, end: { line: 12 }, sourcefile: '/repo/m.py' } }
      const olDef = { id: { name: 'run' }, loc: { start: { line: 20 }, end: { line: 22 }, sourcefile: '/repo/m.py' } }
      const origFclos: FclosLike = {
        vtype: 'fclos',
        parent: parentObj,
        ast: { node: mainDef, fdef: mainDef },
        overloaded: [olDef],
      }

      const mainSel = selectMatchingFclosForEntryPoint([origFclos], { funcLocStart: 10, funcLocEnd: 12 })
      assert.strictEqual(mainSel.length, 1)
      assert.strictEqual(mainSel[0].parent, parentObj)
      assert.deepStrictEqual(mainSel[0].overloaded, [])
      assert.strictEqual(origFclos.overloaded?.length, 1, 'original fclos must not be mutated')

      const olSel = selectMatchingFclosForEntryPoint([origFclos], { funcLocStart: 20, funcLocEnd: 22 })
      assert.strictEqual(olSel.length, 1)
      assert.strictEqual(olSel[0].parent, parentObj)
      assert.strictEqual(olSel[0].ast?.node?.loc?.start?.line, 20)
      assert.deepStrictEqual(olSel[0].overloaded, [])

      assert.deepStrictEqual(selectMatchingFclosForEntryPoint([origFclos], { funcLocStart: 99, funcLocEnd: 100 }), [])

      const prevMode = Config.entryPointMode
      try {
        Config.entryPointMode = 'ONLY_CUSTOM'
        const fakeAnalyzer = { symbolTable: new Map(), ainfo: {} }
        const fakeModuleManager = { _field: { run: origFclos } }

        const defaultChecker = new PythonDefaultTaintChecker({ addFinding: () => {} })
        defaultChecker.checkerRuleConfigContent = {
          entrypoints: [{ filePath: '/m.py', functionName: 'run', attribute: 'MCPTool', funcLocStart: 20, funcLocEnd: 22 }],
        }
        defaultChecker.prepareEntryPoints(fakeAnalyzer, '/repo', fakeModuleManager, {})
        assert.strictEqual(defaultChecker.entryPoints.length, 1)
        assert.strictEqual(defaultChecker.entryPoints[0].entryPointSymVal?.ast?.node?.loc?.start?.line, 20)
        assert.deepStrictEqual(defaultChecker.entryPoints[0].entryPointSymVal?.overloaded, [])

        const callchainChecker = new PythonCallchainChecker({ addFinding: () => {} })
        callchainChecker.checkerRuleConfigContent = {
          entrypoints: [{ filePath: '/m.py', functionName: 'run', attribute: 'MCPTool', funcLocStart: 20, funcLocEnd: 22 }],
        }
        callchainChecker.prepareEntryPoints(fakeAnalyzer, '/repo', fakeModuleManager, {})
        assert.strictEqual(callchainChecker.entryPoints.length, 1)
        assert.strictEqual(callchainChecker.entryPoints[0].entryPointSymVal?.ast?.node?.loc?.start?.line, 20)
        assert.deepStrictEqual(callchainChecker.entryPoints[0].entryPointSymVal?.overloaded, [])
      } finally {
        Config.entryPointMode = prevMode
      }
    })
  })

  describe('end-to-end Python taint scan', () => {
    it('matches exact one-to-one SARIF multiset with zero duplicates and zero false positives', async () => {
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-mcp-ft-e2e-'))
      const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-mcp-ft-report-'))
      const ruleFile = path.join(tmpDir, 'rule_config.json')
      const recorder = recordFindingStr()
      const prevMainDir = Config.maindir
      const prevMainDirPrefix = Config.maindirPrefix
      const prevMode = Config.entryPointMode
      const prevSource = Config.entryPointAndSourceAtSameTime
      const prevEnabled = Config.pythonFunctionToolCollectorEnabled
      const prevDecorators = Config.pythonFunctionToolDecorators

      try {
        const fixtures = [
          MCP_FIXTURE,
          SHIM_FIXTURE,
          FT_FIXTURE,
          SUBSCRIPT_FIXTURE,
          MATRIX_FIXTURE,
          OTHER_MOD_FIXTURE,
          CROSS_INVALID_FIXTURE,
          LIFECYCLE_FIXTURE,
          R5_FIXTURE,
          R6_FIXTURE,
          R7_FIXTURE,
          R8_FIXTURE,
          R9_FIXTURE,
          R10_FIXTURE,
        ]
        for (const fixture of fixtures) {
          fs.copyFileSync(fixture, path.join(tmpDir, path.basename(fixture)))
        }
        fs.writeFileSync(
          ruleFile,
          JSON.stringify(
            [
              {
                checkerIds: ['taint_flow_python_input_inner'],
                sources: { TaintSource: [] },
                sinks: { FuncCallTaintSink: [{ fsig: 'os.system', args: [0] }] },
              },
            ],
            null,
            2,
          ),
        )

        Config.entryPointMode = 'BOTH'
        Config.entryPointAndSourceAtSameTime = true
        Config.pythonFunctionToolCollectorEnabled = true
        Config.pythonFunctionToolDecorators = undefined
        recorder.clearResult()

        const loggedChunks: string[] = []
        const origStdoutWrite = process.stdout.write.bind(process.stdout)
        process.stdout.write = ((chunk: unknown, ...rest: unknown[]): boolean => {
          loggedChunks.push(String(chunk))
          return (origStdoutWrite as (...args: unknown[]) => boolean)(chunk, ...rest)
        }) as typeof process.stdout.write
        try {
          await execute(
            null,
            [
              tmpDir,
              '--ruleConfigFile',
              ruleFile,
              '--report',
              reportDir,
              '--analyzer',
              'PythonAnalyzer',
              '--checkerIds',
              'taint_flow_python_input_inner',
              '--uastSDKPath',
              UAST4PY_PATH,
            ],
            (...args: unknown[]) => {
              recorder.printAndAppend(...args)
            },
          )
        } finally {
          process.stdout.write = origStdoutWrite
        }
        const loggedLines = loggedChunks.join('').split(/\r?\n/)

        const sarif = JSON.parse(fs.readFileSync(path.join(reportDir, 'report.sarif'), 'utf8')) as {
          runs?: Array<{ tool?: { driver?: { rules?: Array<{ id?: string }> } }; results?: SarifResult[] }>
        }
        const results = sarif.runs?.flatMap((run) => run.results ?? []) ?? []

        const expectedSpecs: ExpectedFindingSpec[] = [
          // mcp_tools.py (including official SDK v1.12.4 async 2-arg call_tool callbacks)
          { fn: 'sync_mcp_tool', attr: 'MCPTool', file: 'mcp_tools.py', sourceLine: 45, sinkLine: 46 },
          { fn: 'async_mcp_tool', attr: 'MCPTool', file: 'mcp_tools.py', sourceLine: 50, sinkLine: 51 },
          { fn: 'call_tool_official', attr: 'MCPTool', file: 'mcp_tools.py', sourceLine: 55, sinkLine: 57 },
          { fn: 'chained_self_mcp_tool', attr: 'MCPTool', file: 'mcp_tools.py', sourceLine: 62, sinkLine: 63 },
          { fn: 'chained_app_server_call_tool', attr: 'MCPTool', file: 'mcp_tools.py', sourceLine: 67, sinkLine: 69 },
          { fn: 'dup_mcp_tool', attr: 'MCPTool', file: 'mcp_tools.py', sourceLine: 75, sinkLine: 76 },
          { fn: 'nested_mcp_tool', attr: 'MCPTool', file: 'mcp_tools.py', sourceLine: 81, sinkLine: 82 },
          { fn: 'method_mcp_tool', attr: 'MCPTool', file: 'mcp_tools.py', sourceLine: 92, sinkLine: 93 },
          { fn: 'cls_mcp_tool', attr: 'MCPTool', file: 'mcp_tools.py', sourceLine: 97, sinkLine: 98 },
          { fn: 'cond_mcp_tool', attr: 'MCPTool', file: 'mcp_tools.py', sourceLine: 107, sinkLine: 108 },
          { fn: 'try_mcp_tool', attr: 'MCPTool', file: 'mcp_tools.py', sourceLine: 113, sinkLine: 114 },
          { fn: 'except_mcp_tool', attr: 'MCPTool', file: 'mcp_tools.py', sourceLine: 119, sinkLine: 120 },
          { fn: 'finally_mcp_tool', attr: 'MCPTool', file: 'mcp_tools.py', sourceLine: 123, sinkLine: 124 },
          // bare_decorator_shim.py (runnable shim)
          { fn: 'bare_mcp_tool', attr: 'MCPTool', file: 'bare_decorator_shim.py', sourceLine: 34, sinkLine: 35 },
          { fn: 'call_tool_bare', attr: 'MCPTool', file: 'bare_decorator_shim.py', sourceLine: 39, sinkLine: 40 },
          { fn: 'chained_bare_tool', attr: 'MCPTool', file: 'bare_decorator_shim.py', sourceLine: 44, sinkLine: 45 },
          { fn: 'dup_bare_mcp_tool', attr: 'MCPTool', file: 'bare_decorator_shim.py', sourceLine: 50, sinkLine: 51 },
          // function_tools.py (including legitimate default @app.tool() and @app.tool)
          { fn: 'ft_override', attr: 'FunctionTool', file: 'function_tools.py', sourceLine: 56, sinkLine: 57 },
          { fn: 'ft_self_mcp', attr: 'MCPTool', file: 'function_tools.py', sourceLine: 66, sinkLine: 67 },
          { fn: 'ft_dup', attr: 'FunctionTool', file: 'function_tools.py', sourceLine: 72, sinkLine: 73 },
          { fn: 'nested_ft', attr: 'FunctionTool', file: 'function_tools.py', sourceLine: 78, sinkLine: 79 },
          { fn: 'method_ft', attr: 'FunctionTool', file: 'function_tools.py', sourceLine: 89, sinkLine: 90 },
          { fn: 'app_tool_default', attr: 'FunctionTool', file: 'function_tools.py', sourceLine: 94, sinkLine: 95 },
          { fn: 'app_tool_bare', attr: 'FunctionTool', file: 'function_tools.py', sourceLine: 99, sinkLine: 100 },
          // binding_and_matrix.py
          { fn: 'bound_fastmcp_tool', attr: 'MCPTool', file: 'binding_and_matrix.py', sourceLine: 27, sinkLine: 28 },
          { fn: 'bound_lowlevel_tool', attr: 'MCPTool', file: 'binding_and_matrix.py', sourceLine: 32, sinkLine: 34 },
          { fn: 'bound_module_alias_tool', attr: 'MCPTool', file: 'binding_and_matrix.py', sourceLine: 39, sinkLine: 40 },
          { fn: 'plain_fn', attr: 'MCPTool', file: 'binding_and_matrix.py', sourceLine: 49, sinkLine: 50 },
          { fn: 'inst_method', attr: 'MCPTool', file: 'binding_and_matrix.py', sourceLine: 55, sinkLine: 56 },
          { fn: 'cls_method', attr: 'MCPTool', file: 'binding_and_matrix.py', sourceLine: 60, sinkLine: 61 },
          { fn: 'static_cmd', attr: 'MCPTool', file: 'binding_and_matrix.py', sourceLine: 70, sinkLine: 71 },
          { fn: 'static_cls', attr: 'MCPTool', file: 'binding_and_matrix.py', sourceLine: 75, sinkLine: 76 },
          { fn: 'run', attr: 'MCPTool', file: 'binding_and_matrix.py', sourceLine: 91, sinkLine: 92 },
          { fn: 'dup', attr: 'MCPTool', file: 'binding_and_matrix.py', sourceLine: 102, sinkLine: 103 },
          { fn: 'same_deco_a', attr: 'MCPTool', file: 'binding_and_matrix.py', sourceLine: 116, sinkLine: 117 },
          { fn: 'same_deco_a', attr: 'MCPTool', file: 'binding_and_matrix.py', sourceLine: 122, sinkLine: 123 },
          // other_module.py
          { fn: 'same_deco_a', attr: 'MCPTool', file: 'other_module.py', sourceLine: 8, sinkLine: 9 },
          // receiver_lifecycle_edge_cases.py
          { fn: 'chained_seq_a', attr: 'MCPTool', file: 'receiver_lifecycle_edge_cases.py', sourceLine: 20, sinkLine: 21 },
          { fn: 'chained_seq_b', attr: 'MCPTool', file: 'receiver_lifecycle_edge_cases.py', sourceLine: 25, sinkLine: 26 },
          { fn: 'scope_a_tool', attr: 'MCPTool', file: 'receiver_lifecycle_edge_cases.py', sourceLine: 46, sinkLine: 47 },
          { fn: 'if_branch_may_mcp_a', attr: 'MCPTool', file: 'receiver_lifecycle_edge_cases.py', sourceLine: 83, sinkLine: 84 },
          { fn: 'if_branch_may_mcp_b', attr: 'MCPTool', file: 'receiver_lifecycle_edge_cases.py', sourceLine: 95, sinkLine: 96 },
          { fn: 'direct_ctor_arg_tool', attr: 'MCPTool', file: 'receiver_lifecycle_edge_cases.py', sourceLine: 157, sinkLine: 158 },
          { fn: 'kw_arg_tool', attr: 'MCPTool', file: 'receiver_lifecycle_edge_cases.py', sourceLine: 165, sinkLine: 166 },
          { fn: 'init_call_tool', attr: 'MCPTool', file: 'receiver_lifecycle_edge_cases.py', sourceLine: 173, sinkLine: 174 },
          { fn: 'multi_call_mcp_first_tool', attr: 'MCPTool', file: 'receiver_lifecycle_edge_cases.py', sourceLine: 189, sinkLine: 190 },
          { fn: 'multi_call_mcp_second_tool', attr: 'MCPTool', file: 'receiver_lifecycle_edge_cases.py', sourceLine: 197, sinkLine: 198 },
          // r5_edge_cases.py
          { fn: 'try_ex_mcp', attr: 'MCPTool', file: 'r5_edge_cases.py', sourceLine: 31, sinkLine: 32 },
          { fn: 'try_fin_mcp', attr: 'MCPTool', file: 'r5_edge_cases.py', sourceLine: 35, sinkLine: 36 },
          { fn: 'try_cond_ex_mcp', attr: 'MCPTool', file: 'r5_edge_cases.py', sourceLine: 48, sinkLine: 49 },
          { fn: 'factory_after_tool', attr: 'MCPTool', file: 'r5_edge_cases.py', sourceLine: 90, sinkLine: 91 },
          { fn: 'factory_cond_tool', attr: 'MCPTool', file: 'r5_edge_cases.py', sourceLine: 106, sinkLine: 107 },
          { fn: 'classmethod_factory_tool', attr: 'MCPTool', file: 'r5_edge_cases.py', sourceLine: 152, sinkLine: 153 },
          // r6_edge_cases.py
          { fn: 'condition_exception_tool', attr: 'MCPTool', file: 'r6_edge_cases.py', sourceLine: 41, sinkLine: 42 },
          { fn: 'local_mcp_tool', attr: 'MCPTool', file: 'r6_edge_cases.py', sourceLine: 74, sinkLine: 75 },
          { fn: 'fresh_param_tool', attr: 'MCPTool', file: 'r6_edge_cases.py', sourceLine: 89, sinkLine: 90 },
          // r7_edge_cases.py
          { fn: 'fallback_tool', attr: 'MCPTool', file: 'r7_edge_cases.py', sourceLine: 19, sinkLine: 20 },
          { fn: 'comparison_fallback', attr: 'MCPTool', file: 'r7_edge_cases.py', sourceLine: 29, sinkLine: 30 },
          { fn: 'finalizer_exception_tool', attr: 'MCPTool', file: 'r7_edge_cases.py', sourceLine: 41, sinkLine: 42 },
          // r8_edge_cases.py
          { fn: 'implicit_finalizer_tool', attr: 'MCPTool', file: 'r8_edge_cases.py', sourceLine: 20, sinkLine: 21 },
          // r9_edge_cases.py
          { fn: 'handler_raise_finally_tool', attr: 'MCPTool', file: 'r9_edge_cases.py', sourceLine: 71, sinkLine: 72 },
        ]

        const actualKeys: string[] = []
        let traceLocations = 0
        for (const r of results) {
          const flowLocs = r.codeFlows?.flatMap((cf) => cf.threadFlows ?? []).flatMap((tf) => tf.locations ?? []) ?? []
          traceLocations += flowLocs.length
          assert.ok(flowLocs.length >= 2, `expected source+sink flow for ${r.entrypoint?.functionName}`)
          const srcLoc = flowLocs[0]?.location?.physicalLocation
          const sinkLoc = flowLocs[flowLocs.length - 1]?.location?.physicalLocation
          const msgText = r.message?.text ?? ''
          assert.ok(msgText.includes('os.system') || (sinkLoc?.region?.snippet?.text ?? '').includes('os.system'))
          assert.strictEqual(flowLocs[0]?.location?.message?.text, 'Step 0', `expected Step 0 for ${r.entrypoint?.functionName}`)
          assert.ok(Boolean(srcLoc?.region?.snippet?.text?.trim()), `missing source snippet for ${r.entrypoint?.functionName}`)
          assert.ok(
            Boolean(sinkLoc?.region?.snippet?.text?.includes('os.system')),
            `missing sink snippet for ${r.entrypoint?.functionName}`,
          )
          const spec: ExpectedFindingSpec = {
            fn: r.entrypoint?.functionName || '',
            attr: r.entrypoint?.attribute as 'MCPTool' | 'FunctionTool',
            file: normalizeUriBase(sinkLoc?.artifactLocation?.uri ?? r.locations?.[0]?.physicalLocation?.artifactLocation?.uri),
            sourceLine: srcLoc?.region?.startLine ?? -1,
            sinkLine: r.locations?.[0]?.physicalLocation?.region?.startLine ?? -1,
          }
          actualKeys.push(multisetKey(spec))
        }

        const expectedKeys = expectedSpecs.map(multisetKey).sort()
        const sortedActualKeys = [...actualKeys].sort()
        const unexpectedFindings = sortedActualKeys.filter((k) => !expectedKeys.includes(k))
        const missingFindings = expectedKeys.filter((k) => !sortedActualKeys.includes(k))
        const sourceTraceCount = loggedLines.filter((l) => l.includes('SOURCE:')).length
        const sinkTraceCount = loggedLines.filter((l) => l.includes('SINK:')).length
        const executedEps = loggedLines.filter((l) => l.includes('Execute entrypoint'))
        const uniqueEps = new Set(executedEps.map((l) => l.replace(/^.*Execute entrypoint \(\d+\/\d+\): /, '').trim()))
        const zeroFindingEps = loggedLines.filter((l) => l.includes('Find 0 findings')).length

        // Machine-computed E2E summary line for audit log
        process.stdout.write(
          `E2E_SUMMARY ${JSON.stringify({
            executedEntrypoints: executedEps.length,
            uniqueExecutedEntrypoints: uniqueEps.size,
            rawFindings: results.length,
            sarifFindings: results.length,
            zeroFindingEntrypoints: zeroFindingEps,
            traceLocations,
            sourceTraceLabels: sourceTraceCount,
            sinkTraceLabels: sinkTraceCount,
            unexpectedFindings: unexpectedFindings.length,
          })}\n`,
        )

        assert.strictEqual(sourceTraceCount, results.length, 'every finding must log a SOURCE: trace label')
        assert.strictEqual(sinkTraceCount, results.length, 'every finding must log a SINK: trace label')
        assert.deepStrictEqual(missingFindings, [], `missing expected findings: ${missingFindings.join(', ')}`)
        assert.deepStrictEqual(unexpectedFindings, [], `unexpected findings: ${unexpectedFindings.join(', ')}`)
        assert.deepStrictEqual(sortedActualKeys, expectedKeys, 'SARIF finding multiset mismatch')
      } finally {
        Config.maindir = prevMainDir
        Config.maindirPrefix = prevMainDirPrefix
        Config.entryPointMode = prevMode
        Config.entryPointAndSourceAtSameTime = prevSource
        Config.pythonFunctionToolCollectorEnabled = prevEnabled
        Config.pythonFunctionToolDecorators = prevDecorators
        fs.rmSync(tmpDir, { recursive: true, force: true })
        fs.rmSync(reportDir, { recursive: true, force: true })
      }
    })
  })
})
