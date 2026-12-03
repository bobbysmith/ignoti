import { describe, expect, it } from 'vitest';
import { validateString, validateUuid } from '@/api/validation.ts';

const MAX_STRING_LENGTH = 100;

describe('validateString', () => {
  it('returns trimmed string for valid input', () => {
    expect(validateString('  hello  ', 'field', MAX_STRING_LENGTH)).toBe('hello');
  });

  it('throws for non-string input', () => {
    expect(() => validateString(123, 'field', MAX_STRING_LENGTH)).toThrow('Invalid field');
    expect(() => validateString(null, 'field', MAX_STRING_LENGTH)).toThrow('Invalid field');
    expect(() => validateString(undefined, 'field', MAX_STRING_LENGTH)).toThrow('Invalid field');
    expect(() => validateString({}, 'field', MAX_STRING_LENGTH)).toThrow('Invalid field');
  });

  it('throws for empty string', () => {
    expect(() => validateString('', 'field', MAX_STRING_LENGTH)).toThrow('Invalid field');
  });

  it('throws for whitespace-only string', () => {
    expect(() => validateString('   ', 'field', MAX_STRING_LENGTH)).toThrow('cannot be empty');
  });

  it('throws when trimmed value exceeds maxLength', () => {
    expect(() =>
      validateString('a'.repeat(MAX_STRING_LENGTH + 1), 'myField', MAX_STRING_LENGTH)
    ).toThrow('exceeds maximum length');
  });

  it('accepts a string exactly at maxLength', () => {
    const val = 'a'.repeat(MAX_STRING_LENGTH);
    expect(validateString(val, 'field', MAX_STRING_LENGTH)).toBe(val);
  });

  it('includes the field name in error messages', () => {
    expect(() => validateString('', 'rootPublicKey', MAX_STRING_LENGTH)).toThrow('rootPublicKey');
    expect(() =>
      validateString('a'.repeat(MAX_STRING_LENGTH + 1), 'rootPublicKey', MAX_STRING_LENGTH)
    ).toThrow('rootPublicKey');
  });
});

describe('validateUuid', () => {
  it('returns a UUID unchanged, in either case', () => {
    const id = '550E8400-e29b-41d4-a716-446655440000';
    expect(validateUuid(id, 'id')).toBe(id);
  });

  it.each([
    undefined,
    42,
    '',
    'x/..',
    '550e8400-e29b-41d4-a716-44665544000',
    ' 550e8400-e29b-41d4-a716-446655440000',
  ])('rejects %j', value => {
    expect(() => validateUuid(value, 'id')).toThrow('id must be a UUID');
  });
});
