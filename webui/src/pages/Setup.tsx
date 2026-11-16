import { useEffect, useRef, useState } from 'react'

type Step = 'welcome' | 'details' | 'creating' | 'recovery' | 'done'

/**
 * Fake first-run setup — a pure front-end simulation of the iPhone
 * app's "Set up a new family" flow (JoinPeopleViews.swift /
 * AppModel.swift), so the unboxing wording can be clicked through
 * in the browser. No API calls, no real keys, nothing is written
 * to localStorage and no identity is touched.
 */

// Invented placeholder words for the sample recovery card, grouped
// like the app groups its secret (chunks of four, AppModel.groupedRecoverySecret).
const SAMPLE_RECOVERY_WORDS = [
  'sample', 'apple', 'harbour', 'meadow',
  'sample', 'river', 'copper', 'willow',
  'sample', 'lantern', 'meadow', 'harbour',
  'sample', 'willow', 'apple', 'river',
]

function groupedSampleWords(): string[] {
  const lines: string[] = []
  for (let i = 0; i < SAMPLE_RECOVERY_WORDS.length; i += 4) {
    lines.push(SAMPLE_RECOVERY_WORDS.slice(i, i + 4).join(' '))
  }
  return lines
}

/**
 * Mirror of AppModel.sanitizedDeviceLabel: the node only accepts
 * letters, digits and `._-` (1-64 chars); anything else becomes a
 * dash, leading/trailing `-`/`.` are trimmed, and an empty label
 * falls back to "iPhone".
 */
function sanitizedDeviceLabel(raw: string): string {
  const cleaned = raw
    .replace(/[^A-Za-z0-9._-]/g, '-')
    .replace(/^[-.]+/, '')
    .replace(/[-.]+$/, '')
  if (!cleaned) return 'iPhone'
  return cleaned.slice(0, 64)
}

export default function Setup() {
  const [step, setStep] = useState<Step>('welcome')
  const [name, setName] = useState('')
  const [label, setLabel] = useState('iPhone')
  const [error, setError] = useState('')
  const [savedConfirmed, setSavedConfirmed] = useState(false)
  const timer = useRef<number | null>(null)

  useEffect(() => {
    return () => {
      if (timer.current !== null) window.clearTimeout(timer.current)
    }
  }, [])

  const trimmedName = name.trim()
  const effectiveLabel = sanitizedDeviceLabel(label.trim())
  const labelWasSanitized = label.trim() !== '' && label.trim() !== effectiveLabel

  const startOver = () => {
    if (timer.current !== null) window.clearTimeout(timer.current)
    setStep('welcome')
    setName('')
    setLabel('iPhone')
    setError('')
    setSavedConfirmed(false)
  }

  const submitDetails = () => {
    // Same plain-language check as AppModel.submitFounderSetup:
    // "Enter your name." — shown inline, never a silent failure.
    if (!trimmedName) {
      setError('Enter your name.')
      return
    }
    setError('')
    setStep('creating')
    timer.current = window.setTimeout(() => setStep('recovery'), 1400)
  }

  return (
    <div>
      <div className="banner">
        Fake setup — for review only. Nothing here is sent to the node, no keys are made, and
        nothing is saved in this browser.
      </div>

      {step === 'welcome' && (
        <div className="card">
          <h2>Set up a new family</h2>
          <p className="status-line">This phone will be the parent phone for your family.</p>
          <div className="row" style={{ marginTop: 10 }}>
            <button onClick={() => setStep('details')}>Set up a new family</button>
          </div>
        </div>
      )}

      {step === 'details' && (
        <div className="card">
          <h2>Set up a new family</h2>
          <p className="status-line">This phone will be the parent phone for your family.</p>

          <label className="field" htmlFor="setup-name">Your name</label>
          <div className="row">
            <input
              id="setup-name"
              type="text"
              value={name}
              onChange={(e) => {
                setName(e.target.value)
                if (error) setError('')
              }}
              style={{ width: 260 }}
              placeholder="Your name"
              autoFocus
            />
          </div>
          {error && <p className="status-line status-bad">{error}</p>}

          <label className="field" htmlFor="setup-label">Label for this phone</label>
          <div className="row">
            <input
              id="setup-label"
              type="text"
              value={label}
              onChange={(e) => setLabel(e.target.value)}
              style={{ width: 260 }}
              placeholder="Label for this phone"
            />
            <button onClick={submitDetails}>Set up a new family</button>
          </div>
          {labelWasSanitized && (
            <p className="status-line">
              Labels can only use letters, numbers and ._- — we’ll use “{effectiveLabel}” for
              this phone.
            </p>
          )}

          <div className="row" style={{ marginTop: 10 }}>
            <button className="secondary" onClick={() => setStep('welcome')}>
              Back
            </button>
          </div>
        </div>
      )}

      {step === 'creating' && (
        <div className="card">
          <h2>Setting up your family…</h2>
          <p className="status-line">Just a moment — getting your family ready.</p>
        </div>
      )}

      {step === 'recovery' && (
        <div className="card">
          <h2>Your family's recovery card</h2>
          <p className="status-line status-ok">Family created — save your recovery card.</p>
          <p className="status-line">
            Save or print this recovery card and keep it somewhere safe. It is the only way back
            into your family if this phone is lost.
          </p>

          <div className="banner">
            Sample only — these are made-up words, not a real recovery card. A real card is
            never shown in this test page.
          </div>
          <div className="pairing-code" style={{ fontSize: 16, letterSpacing: 1 }}>
            {groupedSampleWords().map((line, i) => (
              <div key={i}>{line}</div>
            ))}
          </div>

          <label className="row" style={{ margin: '10px 0' }}>
            <input
              type="checkbox"
              checked={savedConfirmed}
              onChange={(e) => setSavedConfirmed(e.target.checked)}
            />
            <span>I've saved it</span>
          </label>

          <div className="row">
            <button onClick={() => setStep('done')} disabled={!savedConfirmed}>
              Continue
            </button>
            <button className="secondary" onClick={startOver}>
              Start over
            </button>
          </div>
          {!savedConfirmed && (
            <p className="status-line">Tick "I've saved it" to continue.</p>
          )}
        </div>
      )}

      {step === 'done' && (
        <div className="card">
          <h2>✓ Enrolled</h2>
          <p className="status-line status-ok">Enrolled.</p>
          <p className="status-line">
            Name: <strong>{trimmedName}</strong>
          </p>
          <p className="status-line">
            This phone: <strong>{effectiveLabel}</strong>
          </p>
          <p className="status-line">
            That’s the end of the pretend setup — in the real app this is where your family
            opens. Nothing was created or saved here.
          </p>
          <div className="row" style={{ marginTop: 10 }}>
            <button onClick={startOver}>Start over</button>
          </div>
        </div>
      )}
    </div>
  )
}
