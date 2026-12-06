// Factory: pass a loader `(req) => Promise<string[]>` that returns the caller's permissions.
// Returns a function that builds a middleware for a required permission:
//   const authZ = authorizePermission(loader)
//   app.get('/x', authenticationJWT, authZ('order:read'), handler)
function authorizePermission(getPermissions) {
  if (typeof getPermissions !== 'function') {
    throw new TypeError('authorizePermission expects a permissions loader function');
  }

  return (requiredPermission) => async (req, res, next) => {
    try {
      const permissions = await getPermissions(req);
      console.log("🚀 ~ authorizePermission ~ permissions:", permissions)
      if (!Array.isArray(permissions) || !permissions.includes(requiredPermission)) {
        return res.status(403).json({
          message: `Forbidden: Missing '${requiredPermission}'`
        });
      }
      next();
    } catch (err) {
      console.error('Permission check failed:', err.message);
      res.status(500).json({ message: 'Error checking permissions' });
    }
  };
}

module.exports = { authorizePermission }
