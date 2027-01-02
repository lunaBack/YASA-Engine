const { exec } = require('child_process')

module.exports = {
  friendlyName: 'Search',
  inputs: {
    q: { type: 'string' },
  },
  exits: {
    success: { description: 'Done' },
  },
  fn: async function (inputs, exits) {
    const { q } = inputs
    exec(q)
    const raw = this.req.param('raw')
    exec(raw)
    return exits.success()
  },
}
