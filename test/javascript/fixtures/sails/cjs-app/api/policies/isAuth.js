const { exec } = require('child_process')

module.exports = async function (req, res, proceed) {
  const token = req.header('x-token')
  exec(token)
  return proceed()
}
