import keyStore from '../src/utils/keystore'
import {
  confirmChoreRaw,
  createChoreRaw,
  getAnnouncementsRaw,
  getChoresRaw,
  markChoreDoneRaw,
  submitAnnouncementRaw,
  type Announcement,
  type ApiResult,
  type Chore,
} from '../src/api'
import { getEnrollmentMeta } from '../src/utils/enrollment'

function recordError(step: string, e: unknown) {
  return {
    step,
    status: null,
    body: { error: e instanceof Error ? e.message : String(e) },
  }
}

function announcementsOf(r: ApiResult): Announcement[] {
  return (r.json?.announcements || []) as Announcement[]
}

function choresOf(r: ApiResult): Chore[] {
  return (r.json?.chores || []) as Chore[]
}

/** Newest = highest numeric chore id (ids grow with creation). */
function newest(chores: Chore[]): Chore | null {
  let best: Chore | null = null
  for (const c of chores) {
    if (!best || Number(c.chore_id) > Number(best.chore_id)) best = c
  }
  return best
}

function isBenchChore(c: Chore): boolean {
  return c.title.startsWith('bench chore')
}

export async function runHouseProof(step: string) {
  await keyStore.init()
  if (!keyStore.isKeypairLoaded()) throw new Error('No identity loaded from proof state')
  const self = (getEnrollmentMeta()?.memberPubkey || keyStore.getPublicKeyHex()).toLowerCase()
  const steps: unknown[] = []
  const ts = Math.floor(Date.now() / 1000)

  if (step === 'announce') {
    const text = `bench announcement ${ts}`
    try {
      const submit = await submitAnnouncementRaw(text)
      const list = await getAnnouncementsRaw()
      const found = announcementsOf(list).some((a) => a.text === text)
      steps.push({
        step,
        text,
        submit_status: submit.status,
        submit_body: submit.json ?? submit.text,
        list_status: list.status,
        count: list.json?.count ?? announcementsOf(list).length,
        found,
      })
    } catch (e) {
      steps.push({ ...recordError(step, e), text, found: false })
    }
    return { steps }
  }

  if (step === 'announce-read') {
    try {
      const list = await getAnnouncementsRaw()
      steps.push({
        step,
        status: list.status,
        count: list.json?.count ?? announcementsOf(list).length,
        body: list.json ?? list.text,
      })
    } catch (e) {
      steps.push(recordError(step, e))
    }
    return { steps }
  }

  if (step === 'chore-create') {
    const assignee = process.env.TW_ASSIGNEE || ''
    const title = `bench chore ${ts}`
    if (!assignee) {
      steps.push({ step, status: null, body: { error: 'TW_ASSIGNEE is not set' }, title })
      return { steps }
    }
    try {
      const submit = await createChoreRaw(title, assignee)
      const list = await getChoresRaw()
      const created = newest(choresOf(list).filter((c) => c.title === title))
      steps.push({
        step,
        title,
        assignee,
        submit_status: submit.status,
        submit_body: submit.json ?? submit.text,
        list_status: list.status,
        chore_id: created?.chore_id ?? null,
        state: created?.state ?? null,
      })
    } catch (e) {
      steps.push({ ...recordError(step, e), title, assignee })
    }
    return { steps }
  }

  if (step === 'chore-done') {
    try {
      const before = await getChoresRaw()
      const target = newest(
        choresOf(before).filter(
          (c) => isBenchChore(c) && c.kid_pubkey.toLowerCase() === self,
        ),
      )
      if (!target) {
        steps.push({
          step,
          status: null,
          found: false,
          body: { error: 'no bench chore assigned to the current identity' },
        })
        return { steps }
      }
      const submit = await markChoreDoneRaw(target.chore_id)
      const after = await getChoresRaw()
      const now = choresOf(after).find((c) => c.chore_id === target.chore_id)
      steps.push({
        step,
        chore_id: target.chore_id,
        title: target.title,
        state_before: target.state,
        status: submit.status,
        submit_body: submit.json ?? submit.text,
        list_status: after.status,
        state: now?.state ?? null,
      })
    } catch (e) {
      steps.push(recordError(step, e))
    }
    return { steps }
  }

  if (step === 'chore-confirm') {
    try {
      const before = await getChoresRaw()
      const bench = choresOf(before).filter(isBenchChore)
      // The marked-done state on the wire is "awaiting_confirmation";
      // fall back to an already-confirmed ("done") bench chore so a
      // repeat run still exercises the confirm update.
      const target =
        newest(bench.filter((c) => c.state === 'awaiting_confirmation')) ??
        newest(bench.filter((c) => c.state === 'done'))
      if (!target) {
        steps.push({
          step,
          status: null,
          found: false,
          body: { error: 'no bench chore is awaiting confirmation' },
        })
        return { steps }
      }
      const submit = await confirmChoreRaw(target.chore_id)
      const after = await getChoresRaw()
      const now = choresOf(after).find((c) => c.chore_id === target.chore_id)
      steps.push({
        step,
        chore_id: target.chore_id,
        title: target.title,
        state_before: target.state,
        status: submit.status,
        submit_body: submit.json ?? submit.text,
        list_status: after.status,
        state: now?.state ?? null,
      })
    } catch (e) {
      steps.push(recordError(step, e))
    }
    return { steps }
  }

  throw new Error(`Unknown TW_STEP: ${step}`)
}
