module.exports.policies = {
  UserController: {
    findOne: 'isAuth',
  },
}
