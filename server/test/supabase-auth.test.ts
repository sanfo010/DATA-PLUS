import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { ServerConfig } from '../src/config.js'
import { SupabaseTokenAuthenticator } from '../src/supabase-data.js'

const config: ServerConfig = {
  port: 3001,
  supabaseUrl: 'https://auth.example.test',
  supabaseAnonKey: 'test-publishable-key',
  allowedOrigins: [],
}

test('Supabase authenticator verifies the bearer token through auth.getUser', async () => {
  const observedAuthorization: string[] = []
  const fetcher: typeof fetch = async (input, init) => {
    const headers = new Headers(init?.headers)
    observedAuthorization.push(headers.get('Authorization') ?? '')
    const url = String(input)
    if (!url.endsWith('/auth/v1/user')) {
      return Response.json({ message: 'Unexpected test request' }, { status: 500 })
    }
    if (headers.get('Authorization') === 'Bearer signed-test-token') {
      return Response.json({
        id: '00000000-0000-4000-8000-000000000001',
        email: 'user@example.test',
        role: 'authenticated',
        aud: 'authenticated',
        created_at: '2026-01-01T00:00:00.000Z',
        app_metadata: {},
        user_metadata: {},
      })
    }
    return Response.json({ code: 'bad_jwt', message: 'Invalid JWT' }, { status: 401 })
  }

  const authenticator = new SupabaseTokenAuthenticator(config, fetcher)
  const verified = await authenticator.authenticate('signed-test-token')
  assert.equal(verified?.user.id, '00000000-0000-4000-8000-000000000001')
  assert.deepEqual(observedAuthorization, ['Bearer signed-test-token'])

  const invalid = await authenticator.authenticate('bad-token')
  assert.equal(invalid, null)
  assert.deepEqual(observedAuthorization, ['Bearer signed-test-token', 'Bearer bad-token'])
})

test('a disabled saga cannot call the legacy device mutation on an older database', async () => {
  let calls = 0
  const auth = new SupabaseTokenAuthenticator(config, async input => {
    if (String(input).endsWith('/auth/v1/user')) return Response.json({ id: 'owner' })
    calls++
    return Response.json({ id: 'device', user_id: 'owner', status: 'revoked' })
  })
  const context = await auth.authenticate('synthetic-token')
  assert.ok(context)
  await assert.rejects(context.data.revokeDevice('owner', 'device'), { code: 'revocation_unavailable' })
  assert.equal(calls, 0)
})

test('device revocation confirmation requires a single matching, dated and revoked row', async () => {
  const confirmed = { id: 'device', user_id: 'owner', status: 'revoked', revoked_at: '2026-01-02T00:00:00Z' }
  let reply: unknown
  const auth = new SupabaseTokenAuthenticator({ ...config, wireGuardDevicesEnabled: true }, async input =>
    Response.json(String(input).endsWith('/auth/v1/user') ? { id: 'owner' } : reply))
  const context = await auth.authenticate('synthetic-token')
  assert.ok(context)
  for (reply of [[confirmed, confirmed], { ...confirmed, id: 'other' }, { ...confirmed, user_id: 'other' },
    { ...confirmed, status: 'active' }, { ...confirmed, revoked_at: null }, { ...confirmed, revoked_at: 'invalid' }]) {
    await assert.rejects(context.data.revokeDevice('owner', 'device'), { code: 'upstream_invalid_response' })
  }
  reply = confirmed
  assert.deepEqual(await context.data.revokeDevice('owner', 'device'), confirmed)
})
