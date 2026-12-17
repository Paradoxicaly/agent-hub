export const hasSystemNetwork = permissions => Array.isArray(permissions?.system) && permissions.system.includes('network');

export const SYSTEM_NETWORK_NOTE = 'Can install a system network helper (asks for administrator approval) to send all of this computer’s traffic through the app.';

export const systemPermissionView = permissions => hasSystemNetwork(permissions)
  ? { system: permissions.system, systemNotes: [SYSTEM_NETWORK_NOTE] } : {};
