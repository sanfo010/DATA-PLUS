import type { DeviceWireGuardGateway, LockedGateway, LocalWireGuardPeer } from '../../src/gateway-wsl-devices.js'

export class DeviceGateway implements DeviceWireGuardGateway, LockedGateway {
  readonly peers = new Map<string, LocalWireGuardPeer>()

  async enroll(deviceId: string, publicKey: string, assignedIp: string) {
    const existing = this.peers.get(deviceId)
    if (existing?.status === 'revoked') throw new Error('revoked')
    if (existing) {
      if (existing.publicKey !== publicKey) throw new Error('key mismatch')
      existing.interfaceLoaded = true
      return
    }
    const peer: LocalWireGuardPeer = {
      deviceId,
      publicKey,
      assignedIp,
      status: 'active',
      interfaceLoaded: true,
      createdAt: new Date().toISOString(),
      handshakeAt: null,
      rxBytes: '0',
      txBytes: '0',
      serverPublicKey: Buffer.alloc(32, 99).toString('base64'),
      listenPort: 51821,
    }
    this.peers.set(deviceId, peer)
  }
  async getDeviceStatus(deviceId: string) { return this.peers.get(deviceId) ?? null }
  async detach(key: string) {
    for (const peer of this.peers.values()) if (peer.publicKey === key) peer.interfaceLoaded = false
  }
  async remove(deviceId: string, key: string) {
    const peer = this.peers.get(deviceId)
    if (peer?.publicKey === key) this.peers.set(deviceId, { ...peer, status: 'revoked', interfaceLoaded: false })
  }
  private queue = Promise.resolve()
  async exclusive<T>(work: (gateway: LockedGateway) => Promise<T>) {
    const task = this.queue.then(() => work(this))
    this.queue = task.then(() => {}, () => {})
    return task
  }
  async resume() {}
  async setup() {}
  async inventory() {
    const peers = [...this.peers.values()]
    return {
      serverPublicKey: Buffer.alloc(32, 99).toString('base64'),
      live: peers.filter(p => p.interfaceLoaded).map(({ publicKey, assignedIp }) => ({ publicKey, assignedIp })),
      stored: peers.map(({ deviceId, publicKey, assignedIp, status }) => ({
        deviceId, publicKey, assignedIp, revoked: status === 'revoked',
      })),
    }
  }
}
