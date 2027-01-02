const { exec } = require('child_process')

module.exports = {
  friendlyName: 'Unrouted action',
  inputs: { cmd: { type: 'string' } },
  fn: async function (inputs, exits) {
    exec(inputs.cmd)
    return exits.success()
  },
}
