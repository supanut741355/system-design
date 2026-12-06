// Factory: each service injects how to look up the permissions of the current user.
// This keeps the middleware free of any dependency on auth-server (no circular require).
//   getPermissions: (req) => string[] | Promise<string[]>
const createAuthorizePermission = (getPermissions) => (requiredPermission) => {
  return async (req, res, next) => {
    try {
      const currentPermissions = (await getPermissions(req)) || [];
      if (!currentPermissions.includes(requiredPermission)) {
        return res.status(403).json({ message: 'Forbidden: You do not have the required permission' });
      }
      next();
    } catch (err) {
      console.error('authorizePermission error:', err.message);
      return res.status(503).json({ message: 'Unable to verify permissions' });
    }
  };
};

module.exports = createAuthorizePermission;
