const path = require('path');

module.exports = function override(config, env) {
  // libsodium-wrappers' ESM entry imports './libsodium.mjs', which
  // the published package does not ship next to it; the libsodium
  // package does. Point that one relative import at the real file
  // (pre-existing build breakage, reproduced on the base commit).
  config.resolve.alias = {
    ...config.resolve.alias,
    './libsodium.mjs': path.resolve(__dirname, 'node_modules/libsodium/dist/modules-esm/libsodium.mjs'),
  };
  // Suppress Node.js module warnings - libsodium-wrappers handles browser compatibility internally
  config.resolve.fallback = {
    ...config.resolve.fallback,
    crypto: false,
    stream: false,
    buffer: false,
    process: false,
  };

  return config;
};
