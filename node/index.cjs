'use strict';

const native = require('./native/libperm.node');

function validationError(code, message) {
  return Object.assign(new TypeError(message), { code });
}

function validatePath(path) {
  if (typeof path !== 'string') {
    throw validationError('ERR_INVALID_ARG_TYPE', 'path must be a string');
  }
  if (path === '' || path.includes('\0') || !path.isWellFormed()) {
    throw validationError('ERR_INVALID_ARG_VALUE', 'path must be nonempty and well-formed without NUL');
  }
}

function unwrap(result) {
  switch (result.status) {
    case 'success':
      return result.value;
    case 'io': {
      const { message, kind, osError } = result.error;
      throw Object.assign(new Error(message), { code: 'ERR_LIBPERM_IO', kind, osError });
    }
    default:
      throw new Error('Unrecognized native libperm result');
  }
}

async function inspect(path, mode) {
  validatePath(path);
  if (typeof mode !== 'string') {
    throw validationError('ERR_INVALID_ARG_TYPE', 'mode must be a string');
  }
  if (mode !== 'followTarget' && mode !== 'inspectLink') {
    throw validationError('ERR_INVALID_ARG_VALUE', 'mode must be followTarget or inspectLink');
  }
  return unwrap(await native.inspectNative(path, mode === 'inspectLink'));
}

exports.inspect = inspect;
