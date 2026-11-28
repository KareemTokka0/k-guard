'use strict';
// Must be the first thing the agent and the SYSTEM service load. KG_* environment variables exist for tests and
// development (other data folder, policy file, exceptions file, automatic answers). Any program can set user
// environment variables (HKCU\Environment), so the installed copy in Program Files ignores all of them.
const path = require('path');
const ROOT = path.resolve(__dirname, '..', '..');
const INSTALLED_ROOT = /^[a-z]:\\program files\\k guard$/i.test(ROOT);
if (INSTALLED_ROOT) for (const k of Object.keys(process.env)) if (/^KG_/i.test(k)) delete process.env[k];
module.exports = { INSTALLED_ROOT };
