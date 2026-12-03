/**
 * Validation utilities for API client
 */

import { VALIDATION } from '@/constants';
import { ErrorCodes, IgnotiError } from '../core/errors';

/**
 * Validates a string input with length constraints
 * @param value - String value to validate
 * @param fieldName - Name of the field for error messages
 * @param maxLength - Maximum allowed length
 * @returns Trimmed string if valid
 * @throws IgnotiError if validation fails
 */
export function validateString(
  value: unknown,
  fieldName: string,
  maxLength: number = VALIDATION.MAX_STRING_LENGTH
): string {
  if (!value || typeof value !== 'string') {
    throw new IgnotiError(`Invalid ${fieldName} provided`, ErrorCodes.INVALID_INPUT);
  }

  const trimmed = value.trim();
  if (trimmed.length === 0) {
    throw new IgnotiError(`${fieldName} cannot be empty`, ErrorCodes.INVALID_INPUT);
  }

  if (trimmed.length > maxLength) {
    throw new IgnotiError(
      `${fieldName} exceeds maximum length of ${maxLength}`,
      ErrorCodes.INVALID_INPUT
    );
  }

  return trimmed;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Validates that a value is a UUID, so it is safe to place in a URL path
 * @param value - Value to validate
 * @param fieldName - Name of the field for error messages
 * @returns The value, unchanged
 * @throws IgnotiError if the value is not a UUID
 */
export function validateUuid(value: unknown, fieldName: string): string {
  if (typeof value !== 'string' || !UUID_RE.test(value)) {
    throw new IgnotiError(`${fieldName} must be a UUID`, ErrorCodes.INVALID_INPUT);
  }
  return value;
}
