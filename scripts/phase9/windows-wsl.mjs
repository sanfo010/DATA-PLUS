// Run only on a disposable Windows host with an empty Ubuntu WSL2 laboratory.
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { resolve } from 'node:path'
import { existsSync } from 'node:fs'

const root = fileURLToPath(new URL('../../', import.meta.url))
const mobile = resolve(root, 'mobile')
if (process.platform !== 'win32' || process.argv.length !== 3 || process.argv[2] !== '--isolated-lab') {
  console.error('STOP. Windows et un laboratoire WSL2 dédié sont requis.')
  process.exit(2)
}
if (Number(process.versions.node.split('.')[0]) !== 24 || !existsSync(resolve(root, 'node_modules/tsx'))) {
  throw new Error('Installer Node 24 et lancer npm ci dans une copie dédiée.')
}
function run(command, args, cwd = root, env = {}, required = []) {
  const output = execFileSync(command, args, {
    cwd, env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'inherit'],
    encoding: 'utf8', windowsHide: true, timeout: 300_000,
  })
  process.stdout.write(output)
  for (const pattern of required) {
    if (!pattern.test(output)) throw new Error('Unexpected test count or skipped test: ' + pattern)
  }
}
const ubuntu = ['--distribution', 'Ubuntu', '--user', 'root', '--exec']
run('wsl.exe', [...ubuntu, 'bash', '-ec', [
  'grep -qi microsoft-standard-WSL2 /proc/sys/kernel/osrelease',
  'for tool in wg flock ip unshare cat; do command -v "$tool" >/dev/null; done',
  'test ! -e /root/dataplus-lab && test ! -L /root/dataplus-lab || exit 2',
  'test ! -e /sys/class/net/wgdpdev0',
  'test ! -e /sys/class/net/wgdataplus',
  'ip link show >/dev/null',
].join('\n')])
// This private namespace disappears with the process. No host route or key is installed.
run('wsl.exe', [...ubuntu, 'unshare', '--net', '--', 'bash', '-ec',
  'ip link add dev dp9probe type wireguard && wg show dp9probe peers'])
run('cmd.exe', ['/d', '/c', 'flutter pub get --enforce-lockfile'], mobile)
run('cmd.exe', ['/d', '/c',
  'flutter test --no-pub --reporter expanded test/wireguard_key_generator_wsl_integration_test.dart'],
mobile, {
  DATAPLUS_RUN_WSL_WIREGUARD_TEST: '1',
  DATAPLUS_RUN_WSL_STDIN_DIAGNOSTIC: '1',
  DATAPLUS_RUN_WSL_FILE_TEST: '1',
}, [/\+3: All tests passed!/])
run(process.execPath, ['--import', 'tsx', '--test', '--test-reporter=tap', 'server/test/wsl-device-peers.integration.test.ts'],
  root, { DATAPLUS_WG_DEVICE_INTEGRATION_TEST: '1' },
  [/^# tests 1\s*$/m, /^# pass 1\s*$/m, /^# skipped 0\s*$/m])
console.log('PASS 3 tests Flutter et 1 test Node réussis, aucun ignoré. Le cycle Windows complet reste séparé.')
