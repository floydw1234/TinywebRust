import { describe, expect, it } from 'vitest'
import { announcementShows, type Announcement } from '../api'

const base: Announcement = { text: 'hi', created_at: 1000, member_pubkey: 'aa', device_pubkey: 'bb' }

describe('announcementShows (GET /announcements show_until)', () => {
  it('hides a message once its time is up, page open or not', () => {
    const a = { ...base, show_until: 1000 + 14400 }
    expect(announcementShows(a, 1000)).toBe(true)
    expect(announcementShows(a, 1000 + 14399)).toBe(true)
    expect(announcementShows(a, 1000 + 14400)).toBe(false)
  })
  it('keeps a row from a box that sends no show_until (that box filters for itself)', () => {
    expect(announcementShows(base, 10 ** 10)).toBe(true)
  })
})
