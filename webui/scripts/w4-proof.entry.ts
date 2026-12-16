import keyStore from '../src/utils/keystore'
import {
  getEventRsvpsRaw,
  getFamilyRolesRaw,
  getUsersRaw,
  removeFamilyMemberRaw,
  setFamilyRoleRaw,
  submitEventRsvpRaw,
  type ApiResult,
  type AssignableRole,
  type EventRsvp,
  type FamilyRoleMember,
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

function rolesOf(r: ApiResult | null): FamilyRoleMember[] {
  return (Array.isArray(r?.json?.members) ? r.json.members : []) as FamilyRoleMember[]
}

function roleOf(r: ApiResult | null, targetMember: string): string | null {
  const found = rolesOf(r).find(
    (m) => m.member_pubkey.toLowerCase() === targetMember.toLowerCase(),
  )
  return found ? found.role : null
}

export interface W4ProofOptions {
  step?: string
  eventId?: string
  response?: string
  targetMember?: string
  role?: string
  sponsorMember?: string
}

export async function runW4Proof(opts: W4ProofOptions = {}) {
  await keyStore.init()
  if (!keyStore.isKeypairLoaded()) throw new Error('No identity loaded from proof state')
  const self = keyStore.getPublicKeyHex()
  const steps: unknown[] = []
  const want = (name: string) => !opts.step || opts.step === name

  if (want('rsvp')) {
    const eventId = opts.eventId || ''
    const response = opts.response || ''
    if (!eventId) {
      steps.push(
        recordError('rsvp', new Error('TW_EVENT_ID is not set'), {
          event_id: null,
          response: response || null,
          current_member: self,
          own_response_found: false,
          own_response: null,
        }),
      )
    } else if (response !== 'yes' && response !== 'no') {
      steps.push(
        recordError('rsvp', new Error('TW_RESPONSE must be yes or no'), {
          event_id: eventId,
          response: response || null,
          current_member: self,
          own_response_found: false,
          own_response: null,
        }),
      )
    } else {
      try {
        const submit = await submitEventRsvpRaw(eventId, response)
        const list = await getEventRsvpsRaw(eventId)
        const rsvps = (Array.isArray(list.json?.rsvps) ? list.json.rsvps : []) as EventRsvp[]
        const own = rsvps.find((r) => r.member_pubkey.toLowerCase() === self.toLowerCase())
        steps.push({
          step: 'rsvp',
          event_id: eventId,
          response,
          current_member: self,
          submit_status: submit.status,
          submit_body: submit.json ?? submit.text,
          list_status: list.status,
          list_body: list.json ?? list.text,
          count: typeof list.json?.count === 'number' ? list.json.count : rsvps.length,
          rsvps,
          own_response_found: !!own && own.status === response,
          own_response: own ? own.status : null,
        })
      } catch (e) {
        steps.push(
          recordError('rsvp', e, {
            event_id: eventId,
            response,
            current_member: self,
            own_response_found: false,
            own_response: null,
          }),
        )
      }
    }
  }

  if (want('role-roundtrip')) {
    const targetMember = opts.targetMember || ''
    const role = opts.role || ''
    if (!targetMember || !role) {
      steps.push(
        recordError('role-roundtrip', new Error('TW_TARGET_MEMBER / TW_ROLE not set'), {
          target_member: targetMember || null,
          requested_role: role || null,
          target_role: null,
        }),
      )
    } else if (role !== 'super_user' && role !== 'user' && role !== 'fledgling') {
      steps.push(
        recordError(
          'role-roundtrip',
          new Error('TW_ROLE must be super_user, user or fledgling (never founder)'),
          {
            target_member: targetMember,
            requested_role: role,
            target_role: null,
          },
        ),
      )
    } else {
      const phases: unknown[] = []
      const phase = async (name: string, fn: () => Promise<ApiResult>) => {
        try {
          const r = await fn()
          phases.push({ phase: name, status: r.status, body: r.json ?? r.text })
          return r
        } catch (e) {
          phases.push({
            phase: name,
            status: null,
            body: { error: e instanceof Error ? e.message : String(e) },
          })
          return null
        }
      }
      const before = await phase('get_before', () => getFamilyRolesRaw())
      // A fledgling assignment needs an enrolled sponsor; default
      // to the signed-in member unless TW_SPONSOR_MEMBER names one.
      const sponsor = role === 'fledgling' ? opts.sponsorMember || self : undefined
      const set = await phase('set_role', () =>
        setFamilyRoleRaw(targetMember, role as AssignableRole, sponsor),
      )
      const after = await phase('get_after', () => getFamilyRolesRaw())
      steps.push({
        step: 'role-roundtrip',
        target_member: targetMember,
        requested_role: role,
        sponsor_member: sponsor || null,
        phases,
        set_status: set ? set.status : null,
        target_role_before: roleOf(before, targetMember),
        target_role: roleOf(after, targetMember),
      })
    }
  }

  if (want('remove')) {
    const targetMember = opts.targetMember || ''
    if (!targetMember) {
      steps.push(
        recordError('remove', new Error('TW_TARGET_MEMBER is not set'), {
          target_member: null,
          still_listed: null,
        }),
      )
    } else {
      try {
        const removed = await removeFamilyMemberRaw(targetMember)
        const users = await getUsersRaw()
        const listed = (Array.isArray(users.json?.users) ? users.json.users : []) as Array<{
          pubkey?: string
        }>
        const stillListed = listed.some(
          (u) => String(u.pubkey).toLowerCase() === targetMember.toLowerCase(),
        )
        steps.push(
          record('remove', removed, {
            target_member: targetMember,
            users_status: users.status,
            users_body: users.json ?? users.text,
            still_listed: stillListed,
          }),
        )
      } catch (e) {
        steps.push(recordError('remove', e, { target_member: targetMember, still_listed: null }))
      }
    }
  }

  if (opts.step && !['rsvp', 'role-roundtrip', 'remove'].includes(opts.step)) {
    steps.push(recordError(opts.step, new Error(`Unknown TW_STEP: ${opts.step}`)))
  }

  return { steps }
}
