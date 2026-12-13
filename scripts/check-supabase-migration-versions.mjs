import { readdir } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'

const migrationsDirectory = fileURLToPath(new URL('../supabase/migrations/', import.meta.url))
const entries = await readdir(migrationsDirectory, { withFileTypes: true })
const sqlFiles = entries
  .filter((entry) => entry.isFile() && entry.name.endsWith('.sql'))
  .map((entry) => entry.name)
  .sort()

const versions = new Map()
const invalidNames = []

for (const name of sqlFiles) {
  const match = /^(\d+)_.*\.sql$/.exec(name)
  if (!match) {
    invalidNames.push(name)
    continue
  }
  const files = versions.get(match[1]) ?? []
  files.push(name)
  versions.set(match[1], files)
}

if (invalidNames.length > 0) {
  console.error('Invalid Supabase migration filename(s):')
  for (const name of invalidNames) console.error(`  ${name}`)
}

const collisions = [...versions.entries()].filter(([, files]) => files.length > 1)
if (collisions.length > 0) {
  console.error('Duplicate Supabase migration version(s):')
  for (const [version, files] of collisions) {
    console.error(`  ${version}:`)
    for (const name of files) console.error(`    ${name}`)
  }
}

if (invalidNames.length > 0 || collisions.length > 0) {
  console.error('Resolve migration version conflicts before starting a fresh local database.')
  process.exitCode = 1
}
