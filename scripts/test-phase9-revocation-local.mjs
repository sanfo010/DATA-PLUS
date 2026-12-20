import { spawnSync } from 'node:child_process'
import { resolve } from 'node:path'

// Supabase CLI 3.6. Do not load application .env files or accept remote credentials.
const status = spawnSync('supabase', ['status', '--env', '--output-format', 'json'], {
  cwd: resolve(process.argv[2] ?? '.'), encoding: 'utf8',
})
if (status.status !== 0) throw new Error('Start a disposable local Supabase stack with the DataPlus migrations.')
let stack
try {
  stack = JSON.parse(status.stdout)
} catch {
  throw new Error('Cannot read local Supabase CLI status.')
}
if (!/^http:\/\/127\.0\.0\.1:\d+$/.test(stack.API_URL)
  || new URL(stack.DB_URL).hostname !== '127.0.0.1' || !stack.ANON_KEY || !stack.SERVICE_ROLE_KEY) {
  throw new Error('Isolated loopback Supabase required.')
}
const run = spawnSync(process.execPath, ['--import', 'tsx', '--test', 'server/test/revocation.local.test.ts'], {
  stdio: 'inherit',
  env: {
    ...process.env, DATAPLUS_LOCAL_API: stack.API_URL,
    DATAPLUS_LOCAL_ANON: stack.ANON_KEY, DATAPLUS_LOCAL_SERVICE: stack.SERVICE_ROLE_KEY,
  },
})
process.exitCode = run.status ?? 1
