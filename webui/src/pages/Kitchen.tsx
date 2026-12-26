import { useState } from 'react'
import Events from './Events'
import House from './House'
import { Btn, RoomHead } from '../ui'

/** The Kitchen: what's coming up on the left, announcements and chores on the right. */
export default function Kitchen({ identity }: { identity: string | null }) {
  const [tick, setTick] = useState(0)
  const [composing, setComposing] = useState(false)
  return (
    <>
      <RoomHead title="Kitchen" onRefresh={() => setTick((t) => t + 1)}>
        <Btn kind="pri" icon="plus" onClick={() => setComposing(true)}>
          New event
        </Btn>
      </RoomHead>
      <div className="cols">
        <Events identity={identity} tick={tick} composing={composing} onComposing={setComposing} />
        <House identity={identity} tick={tick} />
      </div>
    </>
  )
}
