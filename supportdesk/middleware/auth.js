function isAuthenticated (req, res, next) {
  if (req.session && req.session.userId) return next()
  if (req.logContext) {
    req.logContext.auth_required = true
  }
  res.redirect('/login')
}

function isAdmin (req, res, next) {
  if (req.session && req.session.role === 'admin') return next()
  if (req.logContext) {
    req.logContext.forbidden = true
  }
  res.status(403).send('Accès refusé')
}

module.exports = { isAuthenticated, isAdmin }
