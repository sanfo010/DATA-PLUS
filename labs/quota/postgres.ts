// Transport only for the disposable cluster created by check.sh.
import { spawn } from 'node:child_process'
import { userInfo } from 'node:os'
import { statSync } from 'node:fs'

export function sql(query: string, params: Record<string, string> = {}): Promise<string> {
  const host = process.env.QUOTA_SOCKET ?? ''
  if (
    !/^\/tmp\/dataplus-quota\.[a-zA-Z0-9]{8}$/.test(host) ||
    statSync(host).uid !== userInfo().uid ||
    (statSync(host).mode & 0o077) !== 0
  )
    throw new Error('Private local quota lab required')
  return new Promise((resolve, reject) => {
    const args = Object.entries(params).flatMap(([k, v]) => ['-v', k + '=' + v])
    const child = spawn(
      'psql',
      ['-XwqAt', '-v', 'ON_ERROR_STOP=1', ...args, '-h', host, '-d', 'dataplus_quota_lab'],
      {
        env: { PATH: process.env.PATH, LC_ALL: 'C', PGOPTIONS: '-c statement_timeout=5000' },
        timeout: 10000,
      },
    )
    let out = '',
      err = ''
    child.stdout.on('data', (b) => {
      out += b
    })
    child.stderr.on('data', (b) => {
      err += b
    })
    child.on('error', reject)
    child.stdin.on('error', reject)
    child.on('close', (code) => (code === 0 ? resolve(out.trim()) : reject(new Error(err.split('\n')[0]))))
    child.stdin.end(query + '\n')
  })
}
