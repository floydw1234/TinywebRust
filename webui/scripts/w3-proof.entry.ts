import keyStore from '../src/utils/keystore'
import {
  decryptMessageText,
  getConversation,
  getMissedNotesRaw,
  getReactionsRaw,
  submitMessage,
  submitMissedNoteRaw,
  submitReactionRaw,
  type ApiResult,
} from '../src/api'
import { fromHex, toHex } from '../src/utils/hex'
import {
  createDirectMessage,
  decodeMessagePayload,
  threadItemId,
  threadItemTimestamp,
} from '../src/utils/message'
import {
  deserializeMissedCallNote,
  deserializeRawEnvelope,
  serializeMessage,
} from '../src/utils/protobuf'
import { getContentRecent } from '../src/api'
import { getEnrollmentMeta } from '../src/utils/enrollment'

/**
 * W3 proof — reactions (163) + reply-to + missed-call notes
 * (172), driven end-to-end through the same api.ts functions
 * the Messages/Calls pages use. Modelled on
 * scripts/backup-proof.mjs / w5-proof: state comes from
 * TW_STATE_FILE, the node base URL from TW_BASE_URL, one step
 * from TW_STEP.
 *
 * Steps:
 *  - react:   add TW_EMOJI (default 👍) to the message whose
 *             thread-item id is TW_MESSAGE_ID in context
 *             TW_CONTEXT (default TW_PEER); GET /reactions and
 *             report whether this identity's reaction appears.
 *             The contract keys reactions on the thread-item
 *             id (iPhone Message.threadItemId), not the bare
 *             message timestamp — TW_MESSAGE_ID is that id.
 *  - unreact: remove it again; GET; report it is gone.
 *  - reply:   send a text DM to TW_PEER, then a reply to it;
 *             fetch the conversation and report the reply
 *             record's reply_to (reply field) value and its
 *             timestamp component (reply_to_timestamp).
 *  - note:    post a missed-call note to TW_PEER with a tiny
 *             embedded audio blob; GET /missed-notes and the
 *             sent-content path report whether it appears
 *             with its voice blob id.
 */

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

export interface W3ProofOptions {
  step?: string
  emoji?: string
  messageId?: string
  context?: string
  peer?: string
}

interface ReactionJson {
  target_id?: string
  emoji?: string
  removed?: boolean
  actor_member_pubkey?: string
  updated_at?: number
}

function reactionsOf(r: ApiResult | null): ReactionJson[] {
  return (Array.isArray(r?.json?.reactions) ? r.json.reactions : []) as ReactionJson[]
}

function mineIn(r: ApiResult | null, self: string, targetId: string): ReactionJson | null {
  return (
    reactionsOf(r).find(
      (x) =>
        x.target_id === targetId &&
        String(x.actor_member_pubkey).toLowerCase() === self.toLowerCase() &&
        !x.removed &&
        !!x.emoji,
    ) || null
  )
}

export async function runW3Proof(opts: W3ProofOptions = {}) {
  await keyStore.init()
  if (!keyStore.isKeypairLoaded()) throw new Error('No identity loaded from proof state')
  const self = keyStore.getPublicKeyHex()
  const steps: unknown[] = []
  const want = (name: string) => !opts.step || opts.step === name
  const context = opts.context || opts.peer || ''

  if (want('react')) {
    const targetId = opts.messageId || ''
    const emoji = opts.emoji || '👍'
    if (!targetId || !context) {
      steps.push(
        recordError('react', new Error('TW_MESSAGE_ID / TW_CONTEXT (or TW_PEER) not set'), {
          target_id: targetId || null,
          context: context || null,
          emoji,
          own_reaction_found: false,
        }),
      )
    } else {
      try {
        const before = await getReactionsRaw(context, targetId)
        const prev = mineIn(before, self, targetId)
        const now = Math.floor(Date.now() / 1000)
        const updatedAt = Math.max(now, (prev?.updated_at || 0) + 1)
        const submit = await submitReactionRaw(targetId, context, emoji, false, updatedAt)
        const after = await getReactionsRaw(context, targetId)
        const mine = mineIn(after, self, targetId)
        steps.push(
          record('react', submit, {
            target_id: targetId,
            context,
            emoji,
            updated_at: updatedAt,
            get_status: after.status,
            own_reaction_found: !!mine,
            own_emoji: mine?.emoji || null,
          }),
        )
      } catch (e) {
        steps.push(
          recordError('react', e, {
            target_id: targetId,
            context,
            emoji,
            own_reaction_found: false,
          }),
        )
      }
    }
  }

  if (want('unreact')) {
    const targetId = opts.messageId || ''
    if (!targetId || !context) {
      steps.push(
        recordError('unreact', new Error('TW_MESSAGE_ID / TW_CONTEXT (or TW_PEER) not set'), {
          target_id: targetId || null,
          context: context || null,
          own_reaction_found: null,
          own_reaction_gone: false,
        }),
      )
    } else {
      try {
        const before = await getReactionsRaw(context, targetId, true)
        const prev = reactionsOf(before).find(
          (x) =>
            x.target_id === targetId &&
            String(x.actor_member_pubkey).toLowerCase() === self.toLowerCase(),
        )
        const now = Math.floor(Date.now() / 1000)
        const updatedAt = Math.max(now, (prev?.updated_at || 0) + 1)
        const submit = await submitReactionRaw(targetId, context, '', true, updatedAt)
        const after = await getReactionsRaw(context, targetId)
        const mine = mineIn(after, self, targetId)
        steps.push(
          record('unreact', submit, {
            target_id: targetId,
            context,
            updated_at: updatedAt,
            get_status: after.status,
            own_reaction_found: !!mine,
            own_reaction_gone: !mine,
          }),
        )
      } catch (e) {
        steps.push(
          recordError('unreact', e, {
            target_id: targetId,
            context,
            own_reaction_found: null,
            own_reaction_gone: false,
          }),
        )
      }
    }
  }

  if (want('reply')) {
    const peer = opts.peer || ''
    if (!peer) {
      steps.push(
        recordError('reply', new Error('TW_PEER is not set'), {
          peer: null,
          reply_to: null,
          reply_to_timestamp: null,
        }),
      )
    } else {
      try {
        const stamp = Date.now()
        const firstText = `w3 proof first ${stamp}`
        const first = await createDirectMessage(fromHex(peer), firstText)
        await submitMessage(serializeMessage(first))
        const targetId = threadItemId(first)
        const replyText = `w3 proof reply ${stamp}`
        const reply = await createDirectMessage(fromHex(peer), replyText, targetId)
        await submitMessage(serializeMessage(reply))
        const messages = await getConversation(self, peer)
        let found: { reply_to: string; reply_to_timestamp: number; text: string } | null = null
        for (const m of messages) {
          const raw = await decryptMessageText(m)
          if (raw === null) continue
          const payload = decodeMessagePayload(raw)
          if (payload.text === replyText && payload.replyToId) {
            found = {
              reply_to: payload.replyToId,
              reply_to_timestamp: threadItemTimestamp(payload.replyToId),
              text: payload.text,
            }
            break
          }
        }
        steps.push({
          step: 'reply',
          peer,
          target_id: targetId,
          target_timestamp: first.header.timestamp,
          reply_found: !!found,
          reply_to: found?.reply_to || null,
          reply_to_timestamp: found?.reply_to_timestamp ?? null,
          reply_matches_target: found ? found.reply_to === targetId : false,
        })
      } catch (e) {
        steps.push(recordError('reply', e, { peer, reply_to: null, reply_to_timestamp: null }))
      }
    }
  }

  if (want('note')) {
    const peer = opts.peer || ''
    if (!peer) {
      steps.push(
        recordError('note', new Error('TW_PEER is not set'), {
          peer: null,
          call_id: null,
          voice_blob_id: null,
          note_found: false,
        }),
      )
    } else {
      try {
        // A few hundred bytes of stand-in audio; the box
        // stores blobs opaquely (announced, then PUT).
        const audio = new Uint8Array(300)
        for (let i = 0; i < audio.length; i++) audio[i] = (i * 7 + 13) & 0xff
        const { submit, callIdHex, voiceBlobIdHex } = await submitMissedNoteRaw(peer, {
          bytes: audio,
          durationSeconds: 1,
          format: 'm4a',
          filename: 'w3-proof-voice.m4a',
        })
        const list = await getMissedNotesRaw(0)
        const notes = (Array.isArray(list.json?.notes) ? list.json.notes : []) as Array<{
          call_id?: string
          voice_blob_id?: string
        }>
        const inList = notes.find((n) => n.call_id === callIdHex)
        // GET /missed-notes only ever returns notes addressed
        // TO the caller, so also verify on the sent-content
        // path (envelopes sent by this device key).
        let sentFound = false
        let sentVoiceBlobId: string | null = null
        try {
          const deviceHex = getEnrollmentMeta()?.devicePubkey || ''
          if (deviceHex) {
            const recent = await getContentRecent(deviceHex, 172, 100)
            for (const item of recent) {
              const env = deserializeRawEnvelope(fromHex(item.envelope))
              const rec = deserializeMissedCallNote(env.payloadCiphertext)
              if (toHex(rec.callId) === callIdHex) {
                sentFound = true
                sentVoiceBlobId = rec.voiceBlobId.length ? toHex(rec.voiceBlobId) : ''
                break
              }
            }
          }
        } catch {
          /* reported as sent_note_found: false below */
        }
        steps.push(
          record('note', submit, {
            peer,
            call_id: callIdHex,
            voice_blob_id: voiceBlobIdHex,
            get_status: list.status,
            notes_count: notes.length,
            note_found: !!inList,
            note_voice_blob_id: inList?.voice_blob_id || null,
            note_matches_voice_blob: inList ? inList.voice_blob_id === voiceBlobIdHex : false,
            sent_note_found: sentFound,
            sent_voice_blob_id: sentVoiceBlobId,
          }),
        )
      } catch (e) {
        steps.push(
          recordError('note', e, { peer, call_id: null, voice_blob_id: null, note_found: false }),
        )
      }
    }
  }

  return { steps }
}
