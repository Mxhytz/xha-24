'use strict';

/**
 * Public error types.
 *
 * Callers should be able to tell a programmer error (wrong key length, unknown
 * profile, bad option) from a verification failure. Verification failures do
 * not throw: `open`, `sivOpen`, `commitOpen` and `scOpen` return null.
 */

class XhaError extends Error {
  constructor(message) {
    super(message);
    this.name = this.constructor.name;
    Error.captureStackTrace?.(this, this.constructor);
  }
}

class InvalidProfileError extends XhaError {}
class InvalidArgumentError extends XhaError {}
class InvalidKeyError extends XhaError {}
class InvalidNonceError extends XhaError {}

module.exports = {
  XhaError,
  InvalidProfileError,
  InvalidArgumentError,
  InvalidKeyError,
  InvalidNonceError,
};
