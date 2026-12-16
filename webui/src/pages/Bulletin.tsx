import { useEffect, useState } from 'react'
import {
  getAnnouncements,
  getGroups,
  getHouseholdConfig,
  getPhotoPosts,
  type Announcement,
  type NodeGroup,
  type PhotoPost,
} from '../api'
import { bulletinGroup, isNeighborhoodKind, pinnedAdultsGroup } from '../utils/bulletin'

interface Props {
  identity: string | null
}

function errText(e: unknown): string {
  return e instanceof Error ? e.message : String(e)
}

/**
 * Bulletin Board (P5): the neighborhood shared space on the
 * neighborhood dataset — the all-neighborhood group chat, the
 * photo wall, and announcements, with the adults' group chat
 * pinned first. Same routes and record shapes as home
 * (groups, photo-posts, announcements); house-only surfaces
 * (chores, location, monitoring, bedrooms) are absent here.
 * Group chat itself is composed in the Messages tab on this
 * same dataset.
 */
export default function Bulletin({ identity }: Props) {
  const [kind, setKind] = useState<string>('')
  const [groups, setGroups] = useState<NodeGroup[]>([])
  const [announcements, setAnnouncements] = useState<Announcement[]>([])
  const [posts, setPosts] = useState<PhotoPost[]>([])
  const [err, setErr] = useState('')

  useEffect(() => {
    if (!identity) return
    let cancelled = false
    void (async () => {
      try {
        const [cfg, gs, anns, ps] = await Promise.all([
          getHouseholdConfig(),
          getGroups(),
          getAnnouncements(),
          getPhotoPosts(),
        ])
        if (cancelled) return
        setKind(cfg.dataset_kind ?? 'home')
        setGroups(gs)
        setAnnouncements(anns)
        setPosts(ps)
      } catch (e) {
        if (!cancelled) setErr(errText(e))
      }
    })()
    return () => {
      cancelled = true
    }
  }, [identity])

  const pinned = pinnedAdultsGroup(groups)
  const bulletin = bulletinGroup(groups)

  return (
    <section>
      <h2>Bulletin Board</h2>
      {!identity && <p>Enroll or sign in to view the bulletin board.</p>}
      {err && <p className="error">{err}</p>}
      {identity && kind && !isNeighborhoodKind(kind) && (
        <p>This family is a home, not a neighborhood. Switch to a neighborhood family to use the bulletin board.</p>
      )}
      {isNeighborhoodKind(kind) && (
        <>
          <h3>Pinned: adults group chat</h3>
          <p>{pinned ? `${pinned.name} (${pinned.members.length} members) — open it in Messages` : 'No adults group yet.'}</p>
          <h3>Neighborhood group chat</h3>
          <p>{bulletin ? `${bulletin.name} (${bulletin.members.length} members) — open it in Messages` : 'No bulletin group yet.'}</p>
          <h3>Announcements</h3>
          {announcements.length === 0 ? (
            <p>No announcements.</p>
          ) : (
            <ul>
              {announcements.map((a, i) => (
                <li key={i}>{a.text}</li>
              ))}
            </ul>
          )}
          <h3>Photo wall</h3>
          {posts.length === 0 ? (
            <p>No photos on the wall.</p>
          ) : (
            <ul>
              {posts.map((p) => (
                <li key={p.blob_id}>{p.caption || p.filename || p.blob_id}</li>
              ))}
            </ul>
          )}
        </>
      )}
    </section>
  )
}
