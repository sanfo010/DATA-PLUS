// Single trusted lab directory. The files survive controller/database restarts
// and disappear with the disposable cluster. Never persist a WireGuard key.
import {
  closeSync, constants, fstatSync, fsyncSync, linkSync, lstatSync, openSync,
  readFileSync, unlinkSync, writeFileSync,
} from 'node:fs'
import { createHash, randomUUID } from 'node:crypto'
import { userInfo } from 'node:os'
import { join } from 'node:path'

type Identity = { s: string; e: string; gw: string; p: string; seq: string }
type Reading = { rx: string; tx: string; end: string }
type RecordV1 = Identity & Reading & { event: string }
const uuid = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/
const digest = (s: string) => createHash('sha256').update(s).digest('hex')
const octets = (s: string) => typeof s === 'string' && /^(0|[1-9][0-9]{0,19})$/.test(s)
  && BigInt(s) <= 18446744073709551615n

function location(id: Identity) {
  const dir = process.env.QUOTA_SOCKET ?? ''
  if (!/^\/tmp\/dataplus-quota\.[A-Za-z0-9]{8}$/.test(dir)) throw Error('Private quota lab required')
  const st = lstatSync(dir)
  if (!st.isDirectory() || st.uid !== userInfo().uid || (st.mode & 0o077)) throw Error('Unsafe lab')
  if (!uuid.test(id.s) || !uuid.test(id.e) || !/^[1-9][0-9]{0,18}$/.test(id.seq)
    || BigInt(id.seq) > 9223372036854775807n || ![id.gw, id.p].every(k => /^[a-f0-9]{64}$/.test(k))) {
    throw Error('Invalid measurement identity')
  }
  return { dir, file: join(dir, id.s + '.' + id.seq + '.json') }
}

function encode(record: RecordV1) {
  const content = JSON.stringify(record)
  return JSON.stringify({ version: 1, record, checksum: digest(content) })
}

export function load(id: Identity): RecordV1 {
  const { file } = location(id)
  const fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
  try {
    const st = fstatSync(fd)
    if (!st.isFile() || st.uid !== userInfo().uid || (st.mode & 0o077) || st.size > 2048) throw Error('Unsafe record')
    const raw = readFileSync(fd, 'utf8')
    const record = JSON.parse(raw)?.record
    if (!record || raw !== encode(record) || Object.keys(record).length !== 9 ||
        !Object.entries(id).every(([k,v]) => record[k] === v) ||
        typeof record.event !== 'string' || !uuid.test(record.event) ||
        !octets(record.rx) || !octets(record.tx) || !['true','false'].includes(record.end)) {
      throw Error('Damaged or unrelated measurement')
    }
    return record
  } finally { closeSync(fd) }
}

export function persist(id: Identity, values: Reading): RecordV1 {
  const { dir, file } = location(id)
  const event = randomUUID()
  const tmp = join(dir, '.' + event + '.tmp')
  const fd = openSync(tmp, 'wx', 0o600)
  try {
    try {
      writeFileSync(fd, encode({ ...id, ...values, event }))
      fsyncSync(fd)
    } finally { closeSync(fd) }
    // A concurrent writer can win this slot. Never overwrite its original ID.
    try { linkSync(tmp, file) } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== 'EEXIST') throw e
    }
  } finally { unlinkSync(tmp) }
  const folder = openSync(dir, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW)
  try { fsyncSync(folder) } finally { closeSync(folder) }
  const stored = load(id)
  if (stored.rx !== values.rx || stored.tx !== values.tx || stored.end !== values.end) {
    throw Error('Measurement conflict')
  }
  return stored
}
