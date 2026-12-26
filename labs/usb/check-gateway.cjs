'use strict'
// Launch the exact compiled program as the desktop client would. The public
// fixture contains no credentials. Bad clients must not produce a success log.
const {spawn} = require('node:child_process')
const path = require('node:path')
const {createConnection} = require('node:net')
const {createInterface} = require('node:readline')
const assert = require('node:assert/strict')
const child = spawn(path.resolve('gateway.exe'), [], {shell: false, windowsHide: true})
const timer = setTimeout(() => {child.kill(); throw Error('no response')}, 12000)
const lines = []
createInterface({input: child.stdout, crlfDelay: Infinity}).on('line', line => {
  lines.push(line)
  const match = /^READY ([0-9]{1,5})$/.exec(line)
  assert.ok(match)
  const socket = createConnection(Number(match[1]), '127.0.0.1')
  socket.on('connect', () => socket.end('HELLO wrong invalid\n'))
  socket.on('data', () => assert.fail('unexpected reply'))
})
child.stdin.end('00000000000000000000000000000000\n')
child.on('close', code => {
  clearTimeout(timer)
  assert.equal(code, 1)
  assert.equal(lines.length, 1)
  console.log('Desktop launch and refusal of unknown client verified')
})
