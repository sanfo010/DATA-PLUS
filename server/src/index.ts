import { createApp } from './app.js'
import type { DevicePeerManager } from './device-peers.js'
import { loadConfig } from './config.js'

try {
  const config = loadConfig()
  const app = createApp(config)
  const onListening = () => {
    console.info(`DataPlus API listening on port ${config.port}.`)
  }
  const server = config.wireGuardLabEnabled || config.wireGuardDevicesEnabled
    ? app.listen(config.port, '127.0.0.1', onListening)
    : app.listen(config.port, onListening)

  const devices: DevicePeerManager | undefined = app.locals.devicePeers
  let timer: NodeJS.Timeout | undefined
  let closing = false
  async function recover() {
    try {
      await devices?.recover()
    } catch {
      console.warn('WireGuard recovery incomplete. Will retry.')
    }
    if (!closing) timer = setTimeout(recover, 15_000).unref()
  }
  if (devices) void recover()

  const shutdown = () => {
    closing = true
    clearTimeout(timer)
    server.close((error) => {
      if (error) {
        console.error('API shutdown failed.')
        process.exitCode = 1
      }
    })
  }

  process.once('SIGINT', shutdown)
  process.once('SIGTERM', shutdown)
} catch (error) {
  const message = error instanceof Error ? error.message : 'Unknown configuration error.'
  console.error(`DataPlus API startup failed: ${message}`)
  process.exitCode = 1
}
