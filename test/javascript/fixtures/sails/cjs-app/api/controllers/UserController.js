const { exec } = require('child_process')

module.exports = {
  findOne: async function (req, res) {
    const id = req.param('id')
    exec(id)
    return res.ok()
  },

  create(req, res) {
    const name = req.body.name
    exec(name)
    return res.ok()
  },

  dumpAll: function (req, res) {
    const params = req.allParams()
    exec(params.cmd)
    return res.ok()
  },

  unroutedSecret: function (req, res) {
    exec(req.query.cmd)
    return res.ok()
  },
}
