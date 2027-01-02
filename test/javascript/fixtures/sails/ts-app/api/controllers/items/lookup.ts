import { exec } from 'child_process'

export default {
  friendlyName: 'Lookup item',
  inputs: {
    term: { type: 'string' },
  },
  fn: async function (inputs: any, exits: any) {
    exec(inputs.term)
    const headerVal = this.req.get('x-search')
    exec(headerVal)
    return exits.success()
  },
}
