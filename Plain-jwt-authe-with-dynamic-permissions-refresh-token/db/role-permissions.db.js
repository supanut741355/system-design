// In-memory role -> permissions store (owned by auth-server)
const rolePermissionsDB = {
  owner: ['read:orders', 'write:orders', 'delete:orders', 'manage:permissions'],
  admin: ['read:orders', 'write:orders'] // Initial permissions for admin
}

module.exports = { rolePermissionsDB }
