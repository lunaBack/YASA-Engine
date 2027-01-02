const { exec } = require('child_process')

function unreferencedHelper(req) {
  exec(req.query.cmd)
}

module.exports = {
  index: function (req, res) {
    const safeCmd = 'echo ok'
    exec(safeCmd)
    {
      const req = { query: { cmd: 'ls' }, param: () => 'ls' }
      exec(req.query.cmd)
      exec(req.param('cmd'))
    }
    const shadowed = function (req) {
      exec(req.query.cmd)
    }
    void shadowed
    return res.ok()
  },
}
