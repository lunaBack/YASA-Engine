const _ = require('lodash')
const { lodashCloneWithTag } = require('../../../../../util/clone-util')
const { findFlaskEntryPointAndSource } = require('../../flask/entrypoint-collector/flask-default-entrypoint')
const { findFastApiEntryPointAndSource } = require('../../fastapi/entrypoint-collector/fastapi-entrypoint')
const {
  findInferenceAiStudioTplEntryPointAndSource,
  findInferenceTritonEntryPointAndSource,
} = require('../../inference/entrypoint-collector/inference-default-entrypoint')
const {
  findMcpEntryPointAndSource,
  collectInvalidatedMcpDecoratorTargets,
} = require('../../mcp/entrypoint-collector/mcp-default-entrypoint')
const { findHttpServerEntryPointAndSource } = require('../../httpserver/entrypoint-collector/httpserver-entrypoint')
const { findTornadoEntryPointAndSource } = require('../../tornado/entrypoint-collector/tornado-entrypoint')
const { findGradioEntryPointAndSource } = require('../../gradio/entrypoint-collector/gradio-default-entrypoint')
const { findAgentUniverseEntryPointAndSource } = require('../../agentuniverse/entrypoint-collector/agentuniverse-entrypoint')
const { findFunctionToolEntryPointAndSource } = require('./function-tool-entrypoint')
const BasicRuleHandler = require('../../../../../checker/common/rules-basic-handler')
const { loadPythonDefaultRule } = require('../../../../../checker/taint/python/python-taint-abstract-checker')
const { extractRelativePath: defaultExtractRelativePath } = require('../../../../../util/file-util')
const {
  normalizeCompositeFileKey,
  normalizeCompositeFuncKey,
  toRelativeFilePath,
} = require('./decorator-collector-util')
const AstUtil = require('../../../../../util/ast-util')

type FileManager = Record<string, any>

interface FindEntryPointResult {
  pyFcEntryPointArray: any[]
  pyFcEntryPointSourceArray: any[]
  lifespanGlobalAssignments: any[]
}

/**
 * Deduplicate overlapping MCPTool and FunctionTool entrypoints only.
 * Prefers MCPTool over FunctionTool when both match the same (file, name, start, end).
 * Other framework attributes (HTTP, inference, etc.) and entries missing funcLocStart pass through untouched.
 * @param entryPoints Raw entrypoints array
 * @returns {any[]} Entrypoints with MCPTool/FunctionTool overlaps deduplicated
 */
function deduplicateEntryPoints(entryPoints: any[]): any[] {
  const result: any[] = []
  const indexByKey = new Map<string, number>()

  for (const ep of entryPoints) {
    if (!ep) {
      continue
    }
    const isDecoratorTool = ep.attribute === 'MCPTool' || ep.attribute === 'FunctionTool'
    if (!isDecoratorTool || ep.funcLocStart == null) {
      result.push(ep)
      continue
    }
    const fileKey = normalizeCompositeFileKey(ep.filePath)
    const funcKey = normalizeCompositeFuncKey(ep.functionName)
    const endKey = ep.funcLocEnd ?? ''
    const dedupKey = `${fileKey}::${funcKey}::${ep.funcLocStart}::${endKey}`

    const existingIdx = indexByKey.get(dedupKey)
    if (existingIdx === undefined) {
      indexByKey.set(dedupKey, result.length)
      result.push(ep)
    } else if (result[existingIdx]?.attribute !== 'MCPTool' && ep.attribute === 'MCPTool') {
      result[existingIdx] = ep
    }
  }
  return result
}

/**
 * Deduplicate parameter taint sources emitted by overlapping MCP/FunctionTool collectors.
 * Preserves sources with different kinds/attributes or missing locStart/locEnd metadata.
 * @param sources Raw taint sources
 * @param dir Project root directory
 * @returns {any[]} Deduplicated sources
 */
function deduplicateSources(sources: any[], dir: string): any[] {
  const result: any[] = []
  const seen = new Set<string>()

  for (const src of sources) {
    if (!src) {
      continue
    }
    if (src.locStart == null || src.locEnd == null) {
      result.push(src)
      continue
    }
    const relFile =
      src.scopeFile === null || src.scopeFile === undefined || src.scopeFile === ''
        ? src.scopeFile
        : toRelativeFilePath(src.scopeFile, dir)
    const fileKey = normalizeCompositeFileKey(relFile !== null ? relFile : src.scopeFile)
    const funcKey = normalizeCompositeFuncKey(src.scopeFunc)
    const key = `${fileKey}::${funcKey}::${src.kind ?? ''}::${src.attribute ?? ''}::${src.path ?? ''}::${src.locStart}::${src.locEnd}`
    if (seen.has(key)) {
      continue
    }
    seen.add(key)
    result.push(src)
  }
  return result
}

/**
 *
 * @param dir
 * @param fileManager
 * @param analyzer
 */
function findPythonFcEntryPointAndSource(dir: string, fileManager: FileManager, analyzer: any): FindEntryPointResult {
  const pyFcEntryPointArray: any[] = []
  const pyFcEntryPointSourceArray: any[] = []
  const lifespanGlobalAssignments: any[] = []
  const filenameAstObj: Record<string, any> = {}
  for (const filename in fileManager) {
    const fileEntry = fileManager[filename]
    if (fileEntry?.astNode?._meta?.nodehash !== undefined) {
      filenameAstObj[filename] = fileEntry.astNode
    }
  }


  const { flaskEntryPointArray, flaskEntryPointSourceArray, flaskLifespanGlobalAssignments } = findFlaskEntryPointAndSource(filenameAstObj, dir)
  if (flaskEntryPointArray) {
    pyFcEntryPointArray.push(...flaskEntryPointArray)
  }
  if (flaskEntryPointSourceArray) {
    pyFcEntryPointSourceArray.push(...flaskEntryPointSourceArray)
  }
  // Flask 应用级生命周期钩子（@app.before_request 等）函数 body 内对全局对象 g 的属性赋值，
  // 复用 lifespan 通道在模块作用域预执行，使跨文件路由内 g.cu/g.db 解析到 sqlite3 类型链
  if (Array.isArray(flaskLifespanGlobalAssignments) && flaskLifespanGlobalAssignments.length > 0) {
    lifespanGlobalAssignments.push(...flaskLifespanGlobalAssignments)
  }

  const { fastApiEntryPointArray, fastApiEntryPointSourceArray, lifespanGlobalAssignments: fastApiLifespanAssignments } = findFastApiEntryPointAndSource(filenameAstObj, dir)
  if (fastApiEntryPointArray) {
    pyFcEntryPointArray.push(...fastApiEntryPointArray)
  }
  if (fastApiEntryPointSourceArray) {
    pyFcEntryPointSourceArray.push(...fastApiEntryPointSourceArray)
  }
  if (fastApiLifespanAssignments) {
    lifespanGlobalAssignments.push(...fastApiLifespanAssignments)
  }

  const { inferenceAiStudioTplEntryPointArray, inferenceAiStudioTplEntryPointSourceArray } =
    findInferenceAiStudioTplEntryPointAndSource(filenameAstObj, dir)
  if (inferenceAiStudioTplEntryPointArray) {
    pyFcEntryPointArray.push(...inferenceAiStudioTplEntryPointArray)
  }
  if (inferenceAiStudioTplEntryPointSourceArray) {
    pyFcEntryPointSourceArray.push(...inferenceAiStudioTplEntryPointSourceArray)
  }

  const { inferenceTritonEntryPointArray, inferenceTritonEntryPointSourceArray } =
    findInferenceTritonEntryPointAndSource(filenameAstObj, dir)
  if (inferenceTritonEntryPointArray) {
    pyFcEntryPointArray.push(...inferenceTritonEntryPointArray)
  }
  if (inferenceTritonEntryPointSourceArray) {
    pyFcEntryPointSourceArray.push(...inferenceTritonEntryPointSourceArray)
  }

  const invalidatedMcpTargets = collectInvalidatedMcpDecoratorTargets(filenameAstObj, dir)
  const { mcpEntryPointArray, mcpEntryPointSourceArray } = findMcpEntryPointAndSource(filenameAstObj, dir)

  const { httpServerEntryPointArray, httpServerEntryPointSourceArray } = findHttpServerEntryPointAndSource(
    filenameAstObj,
    dir
  )
  if (httpServerEntryPointArray) {
    pyFcEntryPointArray.push(...httpServerEntryPointArray)
  }
  if (httpServerEntryPointSourceArray) {
    pyFcEntryPointSourceArray.push(...httpServerEntryPointSourceArray)
  }

  const { tornadoEntryPointArray, tornadoEntryPointSourceArray } = findTornadoEntryPointAndSource(filenameAstObj, dir)
  if (tornadoEntryPointArray) {
    pyFcEntryPointArray.push(...tornadoEntryPointArray)
  }
  if (tornadoEntryPointSourceArray) {
    pyFcEntryPointSourceArray.push(...tornadoEntryPointSourceArray)
  }

  const { gradioEntryPointArray, gradioEntryPointSourceArray } = findGradioEntryPointAndSource(filenameAstObj, dir)
  if (gradioEntryPointArray) {
    pyFcEntryPointArray.push(...gradioEntryPointArray)
  }
  if (gradioEntryPointSourceArray) {
    pyFcEntryPointSourceArray.push(...gradioEntryPointSourceArray)
  }

  const { agentUniverseEntryPointArray, agentUniverseEntryPointSourceArray } = findAgentUniverseEntryPointAndSource(filenameAstObj, dir)
  if (agentUniverseEntryPointArray) {
    pyFcEntryPointArray.push(...agentUniverseEntryPointArray)
  }
  if (agentUniverseEntryPointSourceArray) {
    pyFcEntryPointSourceArray.push(...agentUniverseEntryPointSourceArray)
  }

  // 通用装饰器入口点 collector：识别 @function_tool / @tool / @mcp.tool / @app.tool
  const { functionToolEntryPointArray, functionToolEntryPointSourceArray } = findFunctionToolEntryPointAndSource(
    filenameAstObj,
    dir,
    invalidatedMcpTargets
  )
  // Restrict overlap deduplication strictly to MCPTool + FunctionTool so unrelated frameworks remain untouched.
  const dedupedToolEntryPoints = deduplicateEntryPoints([
    ...(mcpEntryPointArray || []),
    ...(functionToolEntryPointArray || []),
  ])
  const dedupedToolSources = deduplicateSources(
    [...(mcpEntryPointSourceArray || []), ...(functionToolEntryPointSourceArray || [])],
    dir
  )
  pyFcEntryPointArray.push(...dedupedToolEntryPoints)
  pyFcEntryPointSourceArray.push(...dedupedToolSources)

  return {
    pyFcEntryPointArray,
    pyFcEntryPointSourceArray,
    lifespanGlobalAssignments,
  }
}

/**
 *
 * @param fileManager
 * @returns {*}
 */
function findPythonFileEntryPoint(fileManager: FileManager): FileManager {
  return fileManager
}

/**
 *
 */
function getSourceNameList(): string[] {
  const sourceNameList: string[] = []

  const sourceList: any[] = []
  if (Array.isArray(BasicRuleHandler.getRules()) && BasicRuleHandler.getRules().length > 0) {
    for (const rule of BasicRuleHandler.getRules()) {
      if (Array.isArray(rule.sources?.TaintSource)) {
        sourceList.push(...rule.sources.TaintSource)
      }
    }
  }
  const defaultRule = loadPythonDefaultRule()
  if (Array.isArray(defaultRule) && defaultRule.length > 0) {
    for (const rule of defaultRule) {
      if (Array.isArray(rule.sources?.TaintSource)) {
        sourceList.push(...rule.sources.TaintSource)
      }
    }
  }
  if (!sourceList) {
    return sourceNameList
  }
  for (const source of sourceList) {
    if (sourceNameList.includes(source.path)) {
      continue
    }
    sourceNameList.push(source.path)
  }
  return sourceNameList
}

/**
 * 构建 fclos 索引
 * 遍历 moduleManager 一次，建立 (filePath, functionName) -> fclos[] 的映射
 * 用于加速后续的 entrypoint 查找
 *
 * @param moduleManager 模块管理器
 * @param dir 基础目录
 * @param extractRelativePath 路径提取函数
 * @returns {Map<string, any[]>} fclos 索引 Map
 */
function buildFclosIndex(
  moduleManager: any,
  dir: string,
  extractRelativePath: (path: string, dir: string) => string | null
): Map<string, any[]> {
  // 一次性遍历所有 fclos
  const allFclos = AstUtil.satisfy(
    moduleManager,
    (n: any) => n.vtype === 'fclos',
    (node: any, prop: any) => prop === '_field',
    null,
    true
  )

  // 构建索引：(filePath + '::' + functionName) -> fclos[]
  const fclosIndex = new Map<string, any[]>()

  if (Array.isArray(allFclos)) {
    for (const fclos of allFclos) {
      const rawSourcefile = fclos?.ast?.node?.loc?.sourcefile
      let sourcefile: string | null | undefined
      if (rawSourcefile === null || rawSourcefile === undefined || rawSourcefile === '') {
        sourcefile = rawSourcefile
      } else if (extractRelativePath === defaultExtractRelativePath) {
        sourcefile = toRelativeFilePath(rawSourcefile, dir)
      } else {
        sourcefile = extractRelativePath(rawSourcefile, dir)
      }
      const funcName = fclos?.ast?.node?.id?.name

      const fileKey = normalizeCompositeFileKey(sourcefile)
      const funcKey = normalizeCompositeFuncKey(funcName)
      const compositeKey = `${fileKey}::${funcKey}`

      if (!fclosIndex.has(compositeKey)) {
        fclosIndex.set(compositeKey, [])
      }
      fclosIndex.get(compositeKey)!.push(fclos)
    }
  }

  return fclosIndex
}

/**
 * Filter candidate fclos entries by the entrypoint's defining start line when provided.
 * Prevents unrelated same-name methods or nested functions in the same file from cross-binding.
 * @param valFuncs Candidate function closures sharing (filePath, functionName)
 * @param entryPoint Entrypoint with optional funcLocStart
 * @returns {any[]} Matching closures
 */
function filterFclosByEntryPointLoc(valFuncs: any[], entryPoint: any): any[] {
  if (!Array.isArray(valFuncs) || valFuncs.length === 0 || entryPoint?.funcLocStart == null) {
    return valFuncs
  }
  const targetLine = entryPoint.funcLocStart
  return valFuncs.filter((valFunc: any) => {
    if (valFunc?.ast?.node?.loc?.start?.line === targetLine) {
      return true
    }
    const overloaded = valFunc?.overloaded
    if (overloaded != null && overloaded.length > 0 && typeof overloaded.filter === 'function') {
      return overloaded.filter((ol: any) => ol?.loc?.start?.line === targetLine).length > 0
    }
    return false
  })
}

/**
 * Check whether an AST node location matches an entrypoint's start/end lines.
 * @param loc AST loc object
 * @param entryPoint Entrypoint with funcLocStart and optional funcLocEnd
 * @returns {boolean} True when loc matches the entrypoint range
 */
function locMatchesEntryPoint(loc: any, entryPoint: any): boolean {
  if (loc?.start?.line !== entryPoint.funcLocStart) {
    return false
  }
  if (entryPoint.funcLocEnd != null && loc?.end?.line != null) {
    return loc.end.line === entryPoint.funcLocEnd
  }
  return true
}

/**
 * Clone a function closure and bind it to a specific matched overload definition.
 * Never mutates the original closure or its AstBinding instance.
 * @param valFunc Original function closure
 * @param matchedOverload Matched overload AST node
 * @returns {any} Cloned closure bound to matchedOverload
 */
function cloneFclosForOverload(valFunc: any, matchedOverload: any): any {
  const cloned = lodashCloneWithTag(valFunc)
  const clonedDef = _.clone(matchedOverload)
  if (cloned.ast && cloned.ast !== valFunc.ast && cloned.ast.constructor?.name === 'AstBinding') {
    cloned.ast.fdef = clonedDef
    cloned.ast.node = clonedDef
  } else if (valFunc.ast?.constructor?.name === 'AstBinding') {
    const newBinding = Object.assign(Object.create(Object.getPrototypeOf(valFunc.ast)), valFunc.ast)
    newBinding.fdef = clonedDef
    newBinding.node = clonedDef
    cloned.ast = newBinding
  } else {
    cloned.ast = { ...valFunc.ast, fdef: clonedDef, node: clonedDef }
  }
  cloned.parent = valFunc.parent
  cloned.overloaded = []
  return cloned
}

/**
 * Select exact matching closures or overloaded definitions for an entrypoint.
 * Clones only when narrowing overloaded definitions; never mutates the original fclos,
 * preserves parent, and clears unrelated overloaded entries on clones.
 * @param valFuncs Candidate function closures sharing (filePath, functionName)
 * @param entryPoint Entrypoint with optional funcLocStart/funcLocEnd
 * @returns {any[]} Matching (cloned when narrowed) closures
 */
function selectMatchingFclosForEntryPoint(valFuncs: any[], entryPoint: any): any[] {
  if (!Array.isArray(valFuncs) || valFuncs.length === 0 || entryPoint?.funcLocStart == null) {
    return valFuncs
  }
  const selected: any[] = []
  for (const valFunc of valFuncs) {
    const overloaded = valFunc?.overloaded
    const hasOverloads = overloaded != null && overloaded.length > 0 && typeof overloaded.filter === 'function'
    const matchedOverload = hasOverloads
      ? overloaded.filter((ol: any) => locMatchesEntryPoint(ol?.loc, entryPoint))[0] ?? null
      : null
    const mainMatches = locMatchesEntryPoint(valFunc?.ast?.node?.loc, entryPoint)
    if (mainMatches) {
      if (hasOverloads) {
        const cloned = lodashCloneWithTag(valFunc)
        cloned.parent = valFunc.parent
        cloned.overloaded = []
        selected.push(cloned)
      } else {
        selected.push(valFunc)
      }
    } else if (matchedOverload) {
      selected.push(cloneFclosForOverload(valFunc, matchedOverload))
    }
  }
  return selected
}

/**
 * 从索引中查找 fclos
 *
 * @param fclosIndex fclos 索引
 * @param filePath 文件路径
 * @param functionName 函数名
 * @returns {any[] | undefined} fclos 数组或 undefined
 */
function lookupFclos(
  fclosIndex: Map<string, any[]>,
  filePath: string | null | undefined,
  functionName: string
): any[] | undefined {
  // 与 buildFclosIndex 保持完全一致的 key 构建逻辑
  const fileKey = normalizeCompositeFileKey(filePath)
  const funcKey = normalizeCompositeFuncKey(functionName)
  const compositeKey = `${fileKey}::${funcKey}`

  return fclosIndex.get(compositeKey)
}

export = {
  findPythonFcEntryPointAndSource,
  findPythonFileEntryPoint,
  getSourceNameList,
  buildFclosIndex,
  lookupFclos,
  filterFclosByEntryPointLoc,
  selectMatchingFclosForEntryPoint,
  deduplicateEntryPoints,
  deduplicateSources,
}
