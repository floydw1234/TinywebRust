import { useState } from 'react'
import {
  FAMILY_PROFILES,
  getActiveFamilyId,
  switchFamily,
  type FamilyId,
} from './utils/families'

export default function FamilySwitcher() {
  const [active, setActive] = useState<FamilyId>(() => getActiveFamilyId())

  const onSwitch = (id: FamilyId) => {
    if (switchFamily(id)) {
      setActive(id)
      window.location.reload()
    }
  }

  return (
    <span className="family-switcher">
      {(['A', 'B'] as const).map((id) => (
        <button
          key={id}
          type="button"
          className={id === active ? 'active' : ''}
          aria-pressed={id === active}
          onClick={() => onSwitch(id)}
        >
          {FAMILY_PROFILES[id].label}
        </button>
      ))}
      <small className="family-node-base">{FAMILY_PROFILES[active].nodeBase}</small>
    </span>
  )
}
