const { exec } = require('child_process')

module.exports = {
  friendlyName: 'Find one user',
  inputs: {
    userId: { type: 'string' },
  },
  exits: {
    success: { description: 'OK' },
  },
  fn: async function (inputs, exits) {
    exec(inputs.userId)
    return exits.success()
  },
}
