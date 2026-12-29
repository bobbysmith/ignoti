import { describe, expect, it, vi } from 'vitest';
import { DevicesApiClient } from '@/api/devices.ts';
import { VALIDATION } from '@/constants/index.ts';

function makeClient() {
  const makeRequest = vi.fn();
  return { client: new DevicesApiClient(makeRequest), makeRequest };
}

const SESSION_ID = 'session-uuid-1234';
const IAT = 1700000000;
const SIGNATURE = 'sig-abc';
const JTI = 'nonce-uuid-abcd';
const DEVICE_ID = '00000000-0000-4000-8000-00000000000d';

describe('DevicesApiClient', () => {
  describe('getDevices', () => {
    it('calls makeRequest with session headers', async () => {
      const { client, makeRequest } = makeClient();
      makeRequest.mockResolvedValue({ devices: [] });
      await client.getDevices(SESSION_ID, IAT, SIGNATURE, JTI);
      expect(makeRequest).toHaveBeenCalledWith(
        'GET',
        '/api/devices',
        undefined,
        expect.objectContaining({
          Authorization: expect.stringContaining(SESSION_ID),
          'X-Nymity-Timestamp': String(IAT),
          'X-Nymity-Signature': SIGNATURE,
        })
      );
    });

    it('throws when sessionId is empty', async () => {
      const { client } = makeClient();
      await expect(client.getDevices('', IAT, SIGNATURE, JTI)).rejects.toThrow();
    });

    it('throws when signature is empty', async () => {
      const { client } = makeClient();
      await expect(client.getDevices(SESSION_ID, IAT, '', JTI)).rejects.toThrow();
    });

    it('throws when sessionId exceeds MAX_SESSION_TOKEN_LENGTH', async () => {
      const { client } = makeClient();
      const long = 'a'.repeat(VALIDATION.MAX_SESSION_TOKEN_LENGTH + 1);
      await expect(client.getDevices(long, IAT, SIGNATURE, JTI)).rejects.toThrow(
        'exceeds maximum length'
      );
    });
  });

  describe('revokeDevice', () => {
    it('calls makeRequest with deviceId in path and rootSignature in body', async () => {
      const { client, makeRequest } = makeClient();
      makeRequest.mockResolvedValue({ ok: true });
      await client.revokeDevice(DEVICE_ID, 'root-sig');
      expect(makeRequest).toHaveBeenCalledWith('DELETE', expect.stringContaining(DEVICE_ID), {
        rootSignature: 'root-sig',
      });
    });

    it('throws when deviceId is empty', async () => {
      const { client } = makeClient();
      await expect(client.revokeDevice('', 'sig')).rejects.toThrow();
    });

    it('throws when rootSignature is empty', async () => {
      const { client } = makeClient();
      await expect(client.revokeDevice(DEVICE_ID, '')).rejects.toThrow();
    });

    it('throws when rootSignature exceeds MAX_SIGNATURE_LENGTH', async () => {
      const { client } = makeClient();
      const long = 'a'.repeat(VALIDATION.MAX_SIGNATURE_LENGTH + 1);
      await expect(client.revokeDevice(DEVICE_ID, long)).rejects.toThrow('exceeds maximum length');
    });

    it.each(['x/..', `${DEVICE_ID} `])('throws when deviceId %j is not a UUID', async deviceId => {
      const { client, makeRequest } = makeClient();
      await expect(client.revokeDevice(deviceId, 'sig')).rejects.toThrow('deviceId must be a UUID');
      expect(makeRequest).not.toHaveBeenCalled();
    });
  });
});
