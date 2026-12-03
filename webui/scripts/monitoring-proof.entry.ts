import keyStore from '../src/utils/keystore'
import {
  getBoxCapabilitiesRaw,
  getFamilyMonitoringRaw,
  getMonitoringConversationsRaw,
  getMonitoringFlagsRaw,
  getMonitoringMessagesRaw,
  getMonitoringThreadRaw,
  getVisibilityForRaw,
  getVisibilityListRaw,
  putVisibilityRaw,
  type ApiResult,
} from '../src/api'

async function record(call: string, fn: () => Promise<ApiResult>) {
  try {
    const r = await fn()
    return { call, status: r.status, body: r.json ?? r.text }
  } catch (e) {
    return {
      call,
      status: null,
      body: { error: e instanceof Error ? e.message : String(e) },
    }
  }
}

export async function runMonitoringProof(childPubkey: string) {
  await keyStore.init()
  if (!keyStore.isKeypairLoaded()) throw new Error('No identity loaded from proof state')
  const self = keyStore.getPublicKeyHex()
  const zeroGroup = '0'.repeat(64)
  const calls: unknown[] = []

  calls.push(await record('GET /family/box-capabilities', () => getBoxCapabilitiesRaw()))
  calls.push(await record('GET /family/monitoring', () => getFamilyMonitoringRaw()))
  calls.push(
    await record(`GET /family/visibility?member=${self}`, () => getVisibilityForRaw(self)),
  )
  calls.push(await record('GET /family/visibility', () => getVisibilityListRaw()))
  calls.push(
    await record(
      `PUT /family/visibility {member: ${childPubkey}, level: "full", monitored: true}`,
      () => putVisibilityRaw(childPubkey, 'full', true),
    ),
  )
  calls.push(
    await record(`GET /monitoring/conversations?member=${childPubkey}`, () =>
      getMonitoringConversationsRaw(childPubkey),
    ),
  )
  calls.push(
    await record(`GET /monitoring/flags?member=${childPubkey}`, () =>
      getMonitoringFlagsRaw(childPubkey),
    ),
  )
  calls.push(
    await record(`GET /monitoring/messages?member=${childPubkey}`, () =>
      getMonitoringMessagesRaw(childPubkey),
    ),
  )
  calls.push(
    await record(
      `GET /monitoring/thread?member=${childPubkey}&group=${zeroGroup}`,
      () => getMonitoringThreadRaw(childPubkey, zeroGroup),
    ),
  )

  return { self, child: childPubkey, calls }
}
