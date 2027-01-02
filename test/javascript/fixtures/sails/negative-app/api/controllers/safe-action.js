const { exec } = require('child_process')

module.exports = {
  friendlyName: 'Safe action',
  inputs: {
    q: { type: 'string' },
  },
  fn: async function (inputs, exits) {
    exec(String(inputs.internalOnly || ''))
    exec(String(inputs.constructor || ''))
    {
      const inputs = { q: 'safe-local' }
      exec(inputs.q)
    }
    const nestedFn = function () {
      exec(this.req.param('cmd'))
      exec(this.req.query.cmd)
    }
    const shadowedParam = function (inputs) {
      exec(inputs.q)
    }
    void nestedFn
    void shadowedParam
    return exits.success()
  },
}
