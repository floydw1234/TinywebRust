import keyStore from '../src/utils/keystore'
import {
  getHouseholdConfigRaw,
  getHouseholdDevicesRaw,
  getSyncStatusRaw,
  postHouseholdConfigRaw,
  revokeDeviceAsFounderRaw,
  type ApiResult,
} from '../src/api'

function record(step: string, r: ApiResult, extra: Record<string, unknown> = {}) {
  return { step, status: r.status, body: r.json ?? r.text, ...extra }
}

function recordError(step: string, e: unknown, extra: Record<string, unknown> = {}) {
  return {
    step,
    status: null,
    body: { error: e instanceof Error ? e.message : String(e) },
    ...extra,
  }
}

export interface W5ProofOptions {
  step?: string
  targetMember?: string
  targetDevice?: string
}

export async function runW5Proof(opts: W5ProofOptions = {}) {
  await keyStore.init()
  if (!keyStore.isKeypairLoaded()) throw new Error('No identity loaded from proof state')
  const steps: unknown[] = []
  const want = (name: string) => !opts.step || opts.step === name

  if (want('sync-status')) {
    try {
      const r = await getSyncStatusRaw()
      const peers = Array.isArray(r.json?.peers) ? r.json.peers : null
      steps.push(record('sync-status', r, { peer_count: peers ? peers.length : null }))
    } catch (e) {
      steps.push(recordError('sync-status', e, { peer_count: null }))
    }
  }

  if (want('config-roundtrip')) {
    const phases: unknown[] = []
    const phase = async (name: string, fn: () => Promise<ApiResult>) => {
      try {
        const r = await fn()
        phases.push({
          phase: name,
          status: r.status,
          enabled_apps: Array.isArray(r.json?.enabled_apps) ? r.json.enabled_apps : null,
          body: r.json ?? r.text,
        })
        return r
      } catch (e) {
        phases.push({
          phase: name,
          status: null,
          enabled_apps: null,
          body: { error: e instanceof Error ? e.message : String(e) },
        })
        return null
      }
    }
    const ALL_APPS = ['messages', 'calendar', 'photos', 'location', 'files']
    const sameApps = (actual: unknown, expected: string[]) =>
      Array.isArray(actual) &&
      actual.length === expected.length &&
      actual.every((v, i) => v === expected[i])
    await phase('get_before', () => getHouseholdConfigRaw())
    await phase('post_messages', () => postHouseholdConfigRaw(['messages']))
    const afterMessages = await phase('get_after_messages', () => getHouseholdConfigRaw())
    await phase('post_all', () => postHouseholdConfigRaw([...ALL_APPS]))
    const afterAll = await phase('get_after_all', () => getHouseholdConfigRaw())
    const appsAfterMessages = Array.isArray(afterMessages?.json?.enabled_apps)
      ? afterMessages.json.enabled_apps
      : null
    const appsAfterAll = Array.isArray(afterAll?.json?.enabled_apps) ? afterAll.json.enabled_apps : null
    steps.push({
      step: 'config-roundtrip',
      phases,
      roundtrip_ok: sameApps(appsAfterMessages, ['messages']) && sameApps(appsAfterAll, ALL_APPS),
    })
  }

  if (want('revoke')) {
    const targetMember = opts.targetMember || ''
    const targetDevice = opts.targetDevice || ''
    if (!targetMember || !targetDevice) {
      steps.push(
        recordError('revoke', new Error('TW_TARGET_MEMBER / TW_TARGET_DEVICE not set'), {
          target_member: targetMember || null,
          target_device: targetDevice || null,
          target_status: null,
        }),
      )
    } else {
      try {
        const r = await revokeDeviceAsFounderRaw(targetMember, targetDevice, 'bench revoke proof')
        let targetStatus: string | null = null
        let devicesStatus: number | null = null
        try {
          const d = await getHouseholdDevicesRaw()
          devicesStatus = d.status
          const members = Array.isArray(d.json?.members) ? d.json.members : []
          for (const m of members) {
            if (String(m.member).toLowerCase() !== targetMember.toLowerCase()) continue
            const dev = (m.devices || []).find(
              (x: { device_pubkey?: string }) =>
                String(x.device_pubkey).toLowerCase() === targetDevice.toLowerCase(),
            )
            if (dev) targetStatus = typeof dev.status === 'string' ? dev.status : null
          }
        } catch (e) {
          steps.push(recordError('revoke_devices_after', e))
        }
        steps.push(
          record('revoke', r, {
            target_member: targetMember,
            target_device: targetDevice,
            devices_status: devicesStatus,
            target_status: targetStatus,
          }),
        )
      } catch (e) {
        steps.push(
          recordError('revoke', e, {
            target_member: targetMember,
            target_device: targetDevice,
            target_status: null,
          }),
        )
      }
    }
  }

  return { steps }
}
