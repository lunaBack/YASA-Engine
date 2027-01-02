import { exec } from 'child_process'

export default {
  findOne: async (req: any, res: any) => {
    const filter = req.query.filter
    exec(filter)
    return res.ok()
  },

  upload: (req: any, res: any) => {
    const upstream = req.file('avatar')
    // Direct properties on Skipper Upstream are negative controls (0 findings).
    exec(upstream.fieldName)
    exec(upstream.filename)
    upstream.upload((err: any, files: any[]) => {
      if (err) return res.serverError(err)
      exec(files[0].filename)
      return res.ok()
    })
  },

  unroutedHelper: (req: any, res: any) => {
    exec(req.query.ignored)
    return res.ok()
  },
}
