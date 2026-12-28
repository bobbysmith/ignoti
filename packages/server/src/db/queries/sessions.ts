import { sql } from '../client.js';

interface InsertSessionParams {
  deviceId: string;
  sessionPublicKey: string;
  expiresAt: Date;
}

interface SessionAuthRow {
  session_public_key: string;
  user_id: string;
  device_id: string;
  expires_at: Date;
  revoked_at: Date | null;
  device_revoked_at: Date | null;
}

interface SessionListRow {
  id: string;
  device_id: string;
  created_at: Date;
  last_used_at: Date | null;
  expires_at: Date;
}

interface InsertedSessionRow {
  id: string;
  expires_at: Date;
  user_id: string;
}

/**
 * Creates a session only while its device is unrevoked. `for share` conflicts
 * with the row lock revokeDeviceWithSessions takes, so a concurrent revocation
 * either stops this insert or waits for it and then revokes the new session.
 * Returns undefined when the device is revoked or missing.
 */
export async function insertSession(
  params: InsertSessionParams
): Promise<InsertedSessionRow | undefined> {
  const [session] = await sql<InsertedSessionRow[]>`
    with device as (
      select id, user_id from devices
      where id = ${params.deviceId} and revoked_at is null
      for share
    ),
    inserted as (
      insert into sessions (device_id, session_public_key, expires_at)
      select id, ${params.sessionPublicKey}, ${params.expiresAt} from device
      returning id, expires_at
    )
    select inserted.id, inserted.expires_at, device.user_id from inserted, device
  `;
  return session;
}

// Returns the row regardless of revoked/expired state; the caller verifies the
// signature first, then classifies (revoked vs expired vs active), so only the
// session-key holder learns the granular state.
export async function getSessionWithUser(sessionId: string): Promise<SessionAuthRow | undefined> {
  const [row] = await sql<SessionAuthRow[]>`
    select s.session_public_key, s.device_id, s.expires_at, s.revoked_at, d.user_id,
           d.revoked_at as device_revoked_at
    from sessions s
    join devices d on d.id = s.device_id
    where s.id = ${sessionId}
  `;
  return row;
}

export async function touchSession(sessionId: string): Promise<void> {
  await sql`
    update sessions set last_used_at = now()
    where id = ${sessionId}
  `;
}

export async function getSessionsForUser(userId: string): Promise<SessionListRow[]> {
  return sql<SessionListRow[]>`
    select s.id, s.device_id, s.created_at, s.last_used_at, s.expires_at
    from sessions s
    join devices d on d.id = s.device_id
    where d.user_id = ${userId}
      and d.revoked_at is null
      and s.revoked_at is null
      and s.expires_at > now()
    order by s.created_at desc
  `;
}

export async function revokeSessionForUser(sessionId: string, userId: string): Promise<boolean> {
  const [row] = await sql<{ id: string }[]>`
    update sessions set revoked_at = now()
    where id = ${sessionId}
      and revoked_at is null
      and expires_at > now()
      and device_id in (
        select id from devices where user_id = ${userId} and revoked_at is null
      )
    returning id
  `;
  return row !== undefined;
}

export async function revokeAllSessionsForUser(userId: string): Promise<number> {
  const rows = await sql<{ id: string }[]>`
    update sessions set revoked_at = now()
    where revoked_at is null
      and device_id in (
        select id from devices where user_id = ${userId} and revoked_at is null
      )
    returning id
  `;
  return rows.length;
}
