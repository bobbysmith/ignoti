export { createApiClient } from './api/client';
export { createPasskey, getPasskeyAssertion, isWebAuthnSupported } from './auth/passkey';
export {
  API_ENDPOINTS,
  CRYPTO,
  ERROR_MESSAGES,
  HTTP_HEADERS,
  HTTP_METHODS,
  HTTP_STATUS,
  HTTP_STATUS_RANGES,
  RETRY,
  SESSION,
  TIMEOUTS,
  VALIDATION,
} from './constants';
export {
  base64UrlToBuffer,
  bufferToBase64Url,
  constantTimeEqual,
  fromBase64,
  generateMnemonic,
  generateNonce,
  generateSessionSigningKeypair,
  hash,
  sign,
  stringToBytes,
  toBase64,
  validateMnemonic,
  verify,
} from './core/crypto';
export { ErrorCodes, NymityError } from './core/errors';
export { Nymity } from './nymity';
export type {
  // API Client types
  ApiClientOptions,
  ApiError,
  ApiResponse,
  CreateIdentityResult,
  CreateSessionRequest,
  CreateSessionResponse,
  DeviceInfo,
  // Error types
  ErrorCode,
  // Passkey types
  FormattedCreatePasskeyResponse,
  FormattedGetPasskeyAssertionResponse,
  GetDevicesResponse,
  // Core types
  KeyPair,
  LoginRequest,
  LoginResponse,
  // Nymity SDK types
  NymityOptions,
  RecoverAccountRequest,
  RecoverAccountResponse,
  RecoverIdentityResult,
  RegisterDeviceRequest,
  RegisterDeviceResponse,
  RegisterUserRequest,
  RegisterUserResponse,
  RequestChallengeResponse,
  RevokeDeviceRequest,
  RootKeySet,
  SessionInfo,
  SessionListItem,
} from './types';
