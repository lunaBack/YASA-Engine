/**
 * Build taint source descriptors for selected parameters of a Python function AST node.
 * @param fileName Source file path
 * @param funcName Function name
 * @param funcAst FunctionDefinition AST node
 * @param paramIndexArray Optional whitelist of parameter indices to mark as sources
 * @returns {any[]} Parameter taint source descriptors
 */
function findSourceOfFuncParam(fileName: any, funcName: any, funcAst: any, paramIndexArray?: number[]) {
  const sourceArray: any[] = []

  if (!funcAst || !Array.isArray(funcAst.parameters)) {
    return sourceArray
  }

  for (let index = 0; index < funcAst.parameters.length; index++) {
    const param = funcAst.parameters[index]
    if (!param || (param.type !== 'VariableDeclaration' && param.id?.type !== 'Identifier')) {
      continue
    }
    const paramName = param.id?.name
    if (typeof paramName !== 'string' || !paramName.trim()) {
      continue
    }

    const indexMatch = !paramIndexArray || paramIndexArray.includes(index)
    if (!indexMatch) {
      continue
    }

    const source = {
      introPoint: 4,
      kind: 'PYTHON_INPUT',
      path: paramName,
      scopeFunc: funcName,
      scopeFile: fileName,
      locStart: funcAst.loc?.start?.line,
      locEnd: funcAst.loc?.end?.line,
      locColumnStart: funcAst.loc?.start?.column,
      locColumnEnd: funcAst.loc?.end?.column,
    }
    sourceArray.push(source)
  }

  return sourceArray
}

export = {
  findSourceOfFuncParam,
}
