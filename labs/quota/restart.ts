import assert from 'node:assert/strict'
import { sql } from './postgres.js'
assert.equal(await sql('select available, held, spent from meter.wallet where credit=1000'), '697|0|303')
assert.equal(await sql("select count(*) from meter.lease where state='stop_required'"), '1')
assert.equal(await sql('select sum(charged), count(*) from meter.event'), '1003|5')
console.log('PASS PostgreSQL restart retained balances, pending stop and ledger')
