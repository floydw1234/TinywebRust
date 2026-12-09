import { useEffect, useState } from 'react'
import { getFamilyRoles, getHouseholdConfig } from './api'
import {
  FAMILY_PROFILES,
  getActiveFamilyId,
  getFamilyDisplayName,
  getFamilyKind,
  getFamilyMeta,
  recordFamilyBase,
  setFamilyMeta,
  switchFamily,
  type FamilyId,
} from './utils/families'
import { getBaseUrl } from './api'

const KIND_LABEL: Record<string, string> = {
  home: 'Home',
  hosted: 'Hosted',
  clan: 'Clan',
}

export default function FamilySwitcher({
  identity,
  onFamilyMeta,
}: {
  identity?: string | null
  onFamilyMeta?: () => void
}) {
  const [active, setActive] = useState<FamilyId>(() => getActiveFamilyId())
  const [, setTick] = useState(0)
  const [refreshErr, setRefreshErr] = useState('')

  // Cache the box-served name + own membership kind for the active
  // family. Only the active family can be queried (its keys sign).
  useEffect(() => {
    const base = getBaseUrl()
    if (base !== '/api') recordFamilyBase(localStorage, getActiveFamilyId(), base)
    if (!identity) return
    let cancelled = false
    ;(async () => {
      try {
        const cfg = await getHouseholdConfig()
        if (cancelled) return
        setFamilyMeta(localStorage, active, { householdName: cfg.household_name })
        setTick((t) => t + 1)
        onFamilyMeta?.()
      } catch (e) {
        if (!cancelled) {
          console.error('FamilySwitcher: household config refresh failed:', e)
          setRefreshErr(e instanceof Error ? e.message : String(e))
        }
      }
      try {
        const roles = await getFamilyRoles()
        if (cancelled) return
        const self = roles.find(
          (m) => m.member_pubkey.toLowerCase() === identity.toLowerCase(),
        )
        setFamilyMeta(localStorage, active, {
          membershipKind: self?.membership_kind ?? null,
        })
        setTick((t) => t + 1)
        onFamilyMeta?.()
      } catch (e) {
        if (!cancelled) console.error('FamilySwitcher: roles refresh failed:', e)
      }
    })()
    return () => {
      cancelled = true
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [identity, active])

  const onSwitch = (id: FamilyId) => {
    if (switchFamily(id)) {
      setActive(id)
      window.location.reload()
    }
  }

  const activeMeta = getFamilyMeta(localStorage, active)
  const isHelper = activeMeta.membershipKind === 'helper'

  return (
    <span className="family-switcher">
      <span className="family-current">
        Current family: <strong>{getFamilyDisplayName(localStorage, active)}</strong>{' '}
        <small>
          ({KIND_LABEL[getFamilyKind(localStorage, active)] ?? getFamilyKind(localStorage, active)})
        </small>
      </span>
      {isHelper && <span className="family-helper-note">You help run this house</span>}
      {(['A', 'B'] as const).map((id) => (
        <button
          key={id}
          type="button"
          className={id === active ? 'active' : ''}
          aria-pressed={id === active}
          disabled={id === active}
          onClick={() => onSwitch(id)}
        >
          {id === active
            ? `${getFamilyDisplayName(localStorage, id)} (current)`
            : `Switch to ${getFamilyDisplayName(localStorage, id)}`}
        </button>
      ))}
      <small className="family-node-base">{FAMILY_PROFILES[active].nodeBase}</small>
      {refreshErr && <small className="family-refresh-err">{refreshErr}</small>}
    </span>
  )
}
