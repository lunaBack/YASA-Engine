import * as Constant from '../../../../../util/constant'
import type { EntryPoint } from '../../../common/entrypoint/entrypoint'
import type { CollectedFunctionEntry, SourceLinesCache } from './decorator-collector-util'
import {
  collectDecoratorParamSources,
  collectFunctionEntries,
  extractNameSegments,
  hasOwn,
  toRelativeFilePath,
  unwrapDecoratorCall,
} from './decorator-collector-util'

// eslint-disable-next-line @typescript-eslint/no-var-requires
const config = require('../../../../../config')
// eslint-disable-next-line @typescript-eslint/no-var-requires
const EntryPointClass = require('../../../common/entrypoint/entrypoint')
// eslint-disable-next-line @typescript-eslint/no-var-requires
const { collectInvalidatedMcpDecoratorTargets } = require('../../mcp/entrypoint-collector/mcp-default-entrypoint')

interface ASTObject {
  body?: any[]
  [key: string]: any
}

interface FilenameAstMap {
  [filename: string]: ASTObject
}

interface FunctionToolEntryPointResult {
  functionToolEntryPointArray: EntryPoint[]
  functionToolEntryPointSourceArray: any[]
}

// 通用装饰器入口点识别的默认装饰器名列表
// 覆盖 OpenAI Agents SDK / LangChain / MCP / Flask 等主流框架
const DEFAULT_FUNCTION_TOOL_DECORATORS = ['function_tool', 'tool', 'mcp.tool', 'app.tool']

/**
 * Check whether custom FunctionTool decorators are explicitly configured.
 * @returns {boolean} True when using default decorator names
 */
function isUsingDefaultDecorators(): boolean {
  const configured = config.pythonFunctionToolDecorators
  return !(Array.isArray(configured) && configured.length > 0)
}

/**
 * 从配置读取装饰器名列表，未配置时用默认列表
 * @returns {string[]} 装饰器名列表
 */
function getFunctionToolDecoratorNames(): string[] {
  const configured = config.pythonFunctionToolDecorators
  if (Array.isArray(configured) && configured.length > 0) {
    return configured
  }
  return DEFAULT_FUNCTION_TOOL_DECORATORS
}

/**
 * 从配置读取 collector 注册开关，默认 true
 * @returns {boolean} 是否启用 collector
 */
function isFunctionToolCollectorEnabled(): boolean {
  const enabled = config.pythonFunctionToolCollectorEnabled
  return enabled !== false
}

/**
 * 提取装饰器的规范名
 * - Identifier: 返回 name
 * - MemberAccess: 迭代提取完整点号链（如 self.mcp.tool、agents.tools.function_tool）
 * - CallExpression: 迭代解包 callee（带环与深度保护）
 * @param deco Decorator AST node
 * @param sourceLinesCache Optional per-scan source line cache
 * @returns {string | null} Normalized dotted decorator name or null
 */
function resolveDecoratorName(deco: any, sourceLinesCache?: SourceLinesCache): string | null {
  const target = unwrapDecoratorCall(deco)
  const segments = extractNameSegments(target, sourceLinesCache)
  return segments ? segments.join('.') : null
}

/**
 * Match a resolved decorator name against the configured decorator set.
 * Supports exact full-path match and multi-segment suffix matches (>= 2 segments)
 * so @self.mcp.tool matches 'mcp.tool' while @other.helper.tool does not falsely match bare 'tool'.
 * @param decoName Resolved dotted decorator name
 * @param decoratorNames Allowed decorator names set
 * @returns {boolean} True if matched
 */
function matchesDecoratorName(decoName: string, decoratorNames: Set<string>): boolean {
  if (decoratorNames.has(decoName)) {
    return true
  }
  const parts = decoName.split('.')
  if (parts.length > 2) {
    for (let i = 1; i <= parts.length - 2; i++) {
      if (decoratorNames.has(parts.slice(i).join('.'))) {
        return true
      }
    }
  }
  return false
}

/**
 * Check whether a matched default decorator's receiver was proven invalidated by MCP analysis.
 * @param decoName Resolved dotted decorator name
 * @param invalidatedReceivers Invalidated receiver names for this function candidate
 * @returns {boolean} True when the decorator should be suppressed due to receiver invalidation
 */
function isInvalidatedMcpDecorator(decoName: string, invalidatedReceivers: Set<string> | undefined): boolean {
  if (!invalidatedReceivers || invalidatedReceivers.size === 0) {
    return false
  }
  const parts = decoName.split('.')
  if (parts.length < 2) {
    return false
  }
  const receiver = parts.slice(0, -1).join('.')
  if (invalidatedReceivers.has(receiver)) {
    return true
  }
  return parts.length > 2 && invalidatedReceivers.has(parts.slice(-2, -1).join('.'))
}

/**
 * Check whether any decorator on a function matches the configured FunctionTool set.
 * @param decorators Decorator AST array
 * @param decoratorNames Allowed decorator names set
 * @param sourceLinesCache Source line cache for subscript detection
 * @param invalidatedReceivers Optional invalidated MCP receivers when using defaults
 * @returns {boolean} True when at least one decorator matches
 */
function hasMatchingFunctionToolDecorator(
  decorators: any[],
  decoratorNames: Set<string>,
  sourceLinesCache: SourceLinesCache,
  invalidatedReceivers: Set<string> | undefined
): boolean {
  for (const deco of decorators) {
    const decoName = resolveDecoratorName(deco, sourceLinesCache)
    if (!decoName || !matchesDecoratorName(decoName, decoratorNames)) {
      continue
    }
    if (isInvalidatedMcpDecorator(decoName, invalidatedReceivers)) {
      continue
    }
    return true
  }
  return false
}

/**
 * Validate and emit a single FunctionTool candidate if its decorators match.
 * @param entry Collected function entry with class context
 * @param filename Source file path
 * @param relativeFile Normalized relative file path
 * @param decoratorNames Allowed decorator names set
 * @param entryPoints Output entrypoint array
 * @param entryPointSources Output taint source array
 * @param sourceLinesCache Source line cache
 * @param invalidatedMap Optional invalidated MCP receiver map
 */
function processFunctionToolEntry(
  entry: CollectedFunctionEntry,
  filename: string,
  relativeFile: string,
  decoratorNames: Set<string>,
  entryPoints: EntryPoint[],
  entryPointSources: any[],
  sourceLinesCache: SourceLinesCache,
  invalidatedMap: Map<string, Set<string>> | null
): void {
  const { node: obj, inClass } = entry
  if (!obj || typeof obj !== 'object') {
    return
  }
  if (!Array.isArray(obj._meta?.decorators) || typeof obj.id?.name !== 'string') {
    return
  }
  const funcName = obj.id.name
  const invalidKey = `${relativeFile}::${funcName}::${obj.loc?.start?.line ?? ''}`
  const invalidatedReceivers = invalidatedMap ? invalidatedMap.get(invalidKey) : undefined
  if (!hasMatchingFunctionToolDecorator(obj._meta.decorators, decoratorNames, sourceLinesCache, invalidatedReceivers)) {
    return
  }

  const entryPoint = new EntryPointClass(Constant.ENGIN_START_FUNCALL) as EntryPoint
  entryPoint.filePath = relativeFile
  // entrypoint 匹配依赖 AST 函数名（fclos 索引按 node.id.name 构建）
  entryPoint.functionName = funcName
  entryPoint.attribute = 'FunctionTool'
  entryPoint.funcLocStart = obj.loc?.start?.line as number | undefined
  entryPoint.funcLocEnd = obj.loc?.end?.line as number | undefined
  entryPoint.skipDecorators = true
  entryPoints.push(entryPoint)

  if (config.entryPointAndSourceAtSameTime) {
    const paramSources = collectDecoratorParamSources(filename, funcName, obj, inClass, sourceLinesCache)
    if (paramSources.length > 0) {
      entryPointSources.push(...paramSources)
    }
  }
}

/**
 * Extract FunctionTool entrypoints and sources from a single parsed file AST.
 * @param filename Source file path
 * @param body AST top-level statement array
 * @param dir Project root directory
 * @param decoratorNames Allowed decorator names set
 * @param entryPoints Output entrypoint array
 * @param entryPointSources Output taint source array
 * @param sourceLinesCache Source line cache
 * @param invalidatedMap Optional invalidated MCP receiver map (used only with default decorators)
 */
function collectFunctionToolEntriesFromFile(
  filename: string,
  body: any,
  dir: string,
  decoratorNames: Set<string>,
  entryPoints: EntryPoint[],
  entryPointSources: any[],
  sourceLinesCache: SourceLinesCache,
  invalidatedMap: Map<string, Set<string>> | null
): void {
  const relativeFile = toRelativeFilePath(filename, dir)
  if (!relativeFile) {
    return
  }
  const funcEntries: CollectedFunctionEntry[] = []
  collectFunctionEntries(body, funcEntries, new Set<any>(), 0, false)
  for (const entry of funcEntries) {
    processFunctionToolEntry(
      entry,
      filename,
      relativeFile,
      decoratorNames,
      entryPoints,
      entryPointSources,
      sourceLinesCache,
      invalidatedMap
    )
  }
}

/**
 * 通用装饰器入口点 collector
 *
 * 识别 @function_tool / @tool / @mcp.tool / @app.tool 装饰器为入口点，
 * 把被装饰函数加入 entrypoint 列表，参数标为 TaintSource。
 *
 * 装饰器名列表可配置（config.pythonFunctionToolDecorators），默认覆盖主流 agent tool 框架。
 * collector 注册开关：config.pythonFunctionToolCollectorEnabled（默认 true）。
 * @param filenameAstObj Map of filename to AST root
 * @param dir Project root directory
 * @param invalidatedMcpTargets Optional precomputed invalidated MCP receiver map
 * @returns {FunctionToolEntryPointResult} Collected entrypoints and parameter sources
 */
function findFunctionToolEntryPointAndSource(
  filenameAstObj: FilenameAstMap,
  dir: string,
  invalidatedMcpTargets?: Map<string, Set<string>>
): FunctionToolEntryPointResult {
  const functionToolEntryPointArray: EntryPoint[] = []
  const functionToolEntryPointSourceArray: any[] = []

  if (!isFunctionToolCollectorEnabled() || !filenameAstObj || typeof filenameAstObj !== 'object') {
    return { functionToolEntryPointArray, functionToolEntryPointSourceArray }
  }

  const decoratorNames = new Set(getFunctionToolDecoratorNames())
  const sourceLinesCache: SourceLinesCache = new Map<string, string[] | null>()
  const invalidatedMap = isUsingDefaultDecorators()
    ? invalidatedMcpTargets || collectInvalidatedMcpDecoratorTargets(filenameAstObj, dir)
    : null

  for (const filename in filenameAstObj) {
    if (!hasOwn(filenameAstObj, filename)) {
      continue
    }
    const body = filenameAstObj[filename]?.body
    if (!body) {
      continue
    }
    collectFunctionToolEntriesFromFile(
      filename,
      body,
      dir,
      decoratorNames,
      functionToolEntryPointArray,
      functionToolEntryPointSourceArray,
      sourceLinesCache,
      invalidatedMap
    )
  }

  return { functionToolEntryPointArray, functionToolEntryPointSourceArray }
}

export = { findFunctionToolEntryPointAndSource }
