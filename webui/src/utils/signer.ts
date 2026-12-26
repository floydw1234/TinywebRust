import sodium from 'libsodium-wrappers'
import { fromHex } from './hex'
import { getDeviceStore, getEnrollmentMeta, getMemberStore, initEnrollmentStores } from './enrollment'
import { getWebSession } from './webSession'

/**
 * Who signs a record: the acting member, the acting key, and the
 * signature over a digest. The full test page signs with this browser's
 * enrolled device key; a tab signed in with the member's phone signs
 * with its own browser key (utils/webSession.ts), whose private half
 * never leaves the browser's key store. The box accepts a browser key
 * only for the records its pass covers, as the member who let it in.
 */
export interface RecordSigner {
  memberPubkey: Uint8Array
  devicePubkey: Uint8Array
  sign(digest: Uint8Array): Promise<Uint8Array>
}

/** A signer over raw keys (the enrolled device key, and tests). */
export function secretSigner(memberPubkey: Uint8Array, devicePubkey: Uint8Array, deviceSecret: Uint8Array): RecordSigner {
  return {
    memberPubkey,
    devicePubkey,
    sign: async (digest) => {
      await sodium.ready
      return sodium.crypto_sign_detached(digest, deviceSecret)
    },
  }
}

async function enrolledSigner(): Promise<RecordSigner> {
  await initEnrollmentStores()
  if (!getEnrollmentMeta()) {
    throw new Error('This needs the enrolled identity from the Enroll tab (member + device keys), or signing in with your phone.')
  }
  const memberStore = getMemberStore()
  const deviceStore = getDeviceStore()
  if (!memberStore.isKeypairLoaded() || !deviceStore.isKeypairLoaded()) {
    throw new Error('Enrollment keys are not loaded in this browser (storage was cleared?). Reset and re-enroll from the Enroll tab.')
  }
  return secretSigner(memberStore.getPublicKey(), deviceStore.getPublicKey(), deviceStore._getPrivateKey())
}

/** The signer for this tab: its phone sign-in when it has one, else the enrolled device. */
export async function currentSigner(): Promise<RecordSigner> {
  const session = getWebSession()
  if (session) {
    return { memberPubkey: fromHex(session.memberPubkeyHex), devicePubkey: session.key.publicKey, sign: (d) => session.key.sign(d) }
  }
  return enrolledSigner()
}

/** Whether this tab can sign records at all. */
export async function signerReady(): Promise<boolean> {
  try {
    await currentSigner()
    return true
  } catch {
    return false
  }
}
