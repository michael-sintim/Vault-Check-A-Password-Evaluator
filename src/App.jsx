import { useState, useMemo, useCallback } from 'react'
import { motion, AnimatePresence } from 'framer-motion'
import { Eye, EyeOff, Copy, Check, RefreshCw, ShieldCheck, ShieldAlert, Clock, Fingerprint, Wand2, Lightbulb, AlertTriangle, Lock } from 'lucide-react'
import { ZxcvbnFactory } from '@zxcvbn-ts/core'
import * as common from '@zxcvbn-ts/language-common'
import * as en from '@zxcvbn-ts/language-en'

const zxcvbn = new ZxcvbnFactory({
  translations: en.translations,
  graphs: common.adjacencyGraphs,
  dictionary: { ...common.dictionary, ...en.dictionary },
})

const COLORS = ['#ef4444', '#f97316', '#eab308', '#22c55e', '#06b6d4']
const LABELS = ['Very weak', 'Weak', 'Fair', 'Strong', 'Excellent']

const sha1 = async (s) => {
  const buf = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(s))
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase()
}

// k-anonymity: only the first 5 hash chars ever leave the browser
async function checkBreach(pw) {
  const hash = await sha1(pw)
  const res = await fetch(`https://api.pwnedpasswords.com/range/${hash.slice(0, 5)}`, { headers: { 'Add-Padding': 'true' } })
  if (!res.ok) throw new Error('lookup failed')
  const line = (await res.text()).split('\n').find((l) => l.startsWith(hash.slice(5)))
  return line ? parseInt(line.split(':')[1], 10) : 0
}

const SETS = {
  lower: 'abcdefghijkmnopqrstuvwxyz',
  upper: 'ABCDEFGHJKLMNPQRSTUVWXYZ',
  digits: '23456789',
  symbols: '!@#$%^&*()-_=+[]{};:,.?',
}
function generate(len, opts) {
  const pools = Object.keys(opts).filter((k) => opts[k]).map((k) => SETS[k])
  if (!pools.length) return ''
  const all = pools.join('')
  const rnd = (n) => crypto.getRandomValues(new Uint32Array(1))[0] % n
  const out = pools.map((p) => p[rnd(p.length)]) // guarantee one of each
  while (out.length < len) out.push(all[rnd(all.length)])
  for (let i = out.length - 1; i > 0; i--) { const j = rnd(i + 1); [out[i], out[j]] = [out[j], out[i]] }
  return out.join('')
}

function Gauge({ score, active }) {
  const r = 54, c = 2 * Math.PI * r
  const color = active ? COLORS[score] : '#334155'
  return (
    <div className="gauge">
      <svg viewBox="0 0 128 128">
        <circle cx="64" cy="64" r={r} className="track" />
        <motion.circle cx="64" cy="64" r={r} className="arc" stroke={color}
          strokeDasharray={c} initial={{ strokeDashoffset: c }}
          animate={{ strokeDashoffset: active ? c - (c * (score + 1)) / 5 : c, stroke: color }}
          transition={{ type: 'spring', stiffness: 70, damping: 16 }} />
      </svg>
      <div className="gauge-text">
        <motion.b key={active ? score : -1} initial={{ scale: 0.7, opacity: 0 }} animate={{ scale: 1, opacity: 1 }} style={{ color }}>
          {active ? LABELS[score] : '—'}
        </motion.b>
        <span>{active ? `${score + 1}/5` : 'Waiting'}</span>
      </div>
    </div>
  )
}

export default function App() {
  const [pw, setPw] = useState('')
  const [show, setShow] = useState(false)
  const [copied, setCopied] = useState(false)
  const [breach, setBreach] = useState(null)
  const [len, setLen] = useState(18)
  const [opts, setOpts] = useState({ lower: true, upper: true, digits: true, symbols: true })

  const r = useMemo(() => (pw ? zxcvbn.check(pw) : null), [pw])
  const active = !!pw
  const score = r?.score ?? 0
  const entropy = r ? Math.round(r.guessesLog10 * 3.3219) : 0

  const checks = useMemo(() => [
    ['12+ characters', pw.length >= 12],
    ['Lowercase letter', /[a-z]/.test(pw)],
    ['Uppercase letter', /[A-Z]/.test(pw)],
    ['Number', /\d/.test(pw)],
    ['Symbol', /[^A-Za-z0-9]/.test(pw)],
    ['No repeated runs (aaa)', pw.length > 0 && !/(.)\1{2,}/.test(pw)],
    ['Not a common pattern', !!r && r.sequence.every((s) => !['dictionary', 'sequence', 'spatial', 'date'].includes(s.pattern) || s.token.length < 4)],
  ], [pw, r])

  const onChange = (v) => { setPw(v); setBreach(null) }
  const copy = useCallback(async (t) => { await navigator.clipboard.writeText(t); setCopied(true); setTimeout(() => setCopied(false), 1400) }, [])
  const runBreach = async () => { setBreach('loading'); try { setBreach(await checkBreach(pw)) } catch { setBreach('error') } }
  const gen = () => { const g = generate(len, opts); if (g) { onChange(g); setShow(true) } }

  const times = r && [
    ['Online, throttled', r.crackTimes?.onlineThrottlingXPerHour?.display],
    ['Online, no limit', r.crackTimes?.onlineNoThrottlingXPerSecond?.display],
    ['Offline, slow hash', r.crackTimes?.offlineSlowHashingXPerSecond?.display],
    ['Offline, fast GPU', r.crackTimes?.offlineFastHashingXPerSecond?.display],
  ]

  return (
    <>
      <div className="blobs"><i /><i /><i /></div>
      <main>
        <motion.header initial={{ y: -20, opacity: 0 }} animate={{ y: 0, opacity: 1 }}>
          <div className="logo"><Lock size={22} /></div>
          <h1>Vault<span>Check</span></h1>
          <p>Advanced password analysis that runs 100% in your browser.</p>
        </motion.header>

        <motion.section className="card" initial={{ y: 24, opacity: 0 }} animate={{ y: 0, opacity: 1 }} transition={{ delay: 0.1 }}>
          <div className="input-wrap" style={{ '--c': active ? COLORS[score] : '#475569' }}>
            <Fingerprint size={20} />
            <input type={show ? 'text' : 'password'} value={pw} placeholder="Type or paste a password…"
              onChange={(e) => onChange(e.target.value)} spellCheck={false} autoComplete="off" />
            <button onClick={() => setShow(!show)} aria-label="Toggle visibility">{show ? <EyeOff size={18} /> : <Eye size={18} />}</button>
            <button onClick={() => pw && copy(pw)} aria-label="Copy">{copied ? <Check size={18} color="#22c55e" /> : <Copy size={18} />}</button>
          </div>

          <div className="bars">{[0, 1, 2, 3, 4].map((i) => (
            <motion.span key={i} animate={{ background: active && i <= score ? COLORS[score] : '#1e293b' }} />
          ))}</div>

          <div className="grid">
            <Gauge score={score} active={active} />
            <div className="stats">
              <div className="stat"><small>Entropy</small><b>{active ? `${entropy} bits` : '—'}</b></div>
              <div className="stat"><small>Length</small><b>{pw.length}</b></div>
              <div className="stat"><small>Guesses</small><b>{r ? `10^${r.guessesLog10.toFixed(1)}` : '—'}</b></div>
              <div className="stat"><small>Unique chars</small><b>{new Set(pw).size}</b></div>
            </div>
          </div>
        </motion.section>

        <div className="two">
          <section className="card">
            <h3><ShieldCheck size={16} /> Requirements</h3>
            <ul className="checks">{checks.map(([t, ok]) => (
              <motion.li key={t} animate={{ opacity: active ? 1 : 0.5 }} className={ok ? 'ok' : ''}>
                <span>{ok ? <Check size={12} /> : null}</span>{t}
              </motion.li>))}
            </ul>
          </section>

          <section className="card">
            <h3><Clock size={16} /> Time to crack</h3>
            {times ? times.map(([k, v]) => <div className="row" key={k}><span>{k}</span><b>{v}</b></div>)
              : <p className="muted">Enter a password to see attack estimates.</p>}
          </section>
        </div>

        <AnimatePresence>
          {r && (r.feedback.warning || r.feedback.suggestions.length > 0 || r.sequence.length > 0) && (
            <motion.section className="card" initial={{ opacity: 0, height: 0 }} animate={{ opacity: 1, height: 'auto' }} exit={{ opacity: 0, height: 0 }}>
              <h3><Lightbulb size={16} /> Analysis</h3>
              {r.feedback.warning && <p className="warn"><AlertTriangle size={15} /> {r.feedback.warning}</p>}
              {r.feedback.suggestions.map((s) => <p key={s} className="tip">• {s}</p>)}
              <div className="chips">{r.sequence.map((s, i) => (
                <span key={i} className="chip"><code>{s.token}</code> {s.pattern}</span>))}
              </div>
            </motion.section>
          )}
        </AnimatePresence>

        <section className="card">
          <h3><ShieldAlert size={16} /> Data breach check</h3>
          <p className="muted">Uses the Have I Been Pwned range API. Only the first 5 characters of a SHA-1 hash are sent, so your password never leaves your device.</p>
          <button className="btn" disabled={!pw || breach === 'loading'} onClick={runBreach}>
            {breach === 'loading' ? 'Checking…' : 'Check for leaks'}
          </button>
          {typeof breach === 'number' && (
            <motion.p initial={{ opacity: 0 }} animate={{ opacity: 1 }} className={breach ? 'bad' : 'good'}>
              {breach ? `Found in ${breach.toLocaleString()} known breaches. Do not use this password.` : 'Not found in any known breach.'}
            </motion.p>)}
          {breach === 'error' && <p className="bad">Could not reach the breach service. Try again.</p>}
        </section>

        <section className="card">
          <h3><Wand2 size={16} /> Secure generator</h3>
          <div className="row"><span>Length</span><b>{len}</b></div>
          <input type="range" min="8" max="64" value={len} onChange={(e) => setLen(+e.target.value)} />
          <div className="chips">{Object.keys(opts).map((k) => (
            <button key={k} className={`chip tog ${opts[k] ? 'on' : ''}`} onClick={() => setOpts({ ...opts, [k]: !opts[k] })}>{k}</button>))}
          </div>
          <button className="btn" onClick={gen}><RefreshCw size={15} /> Generate &amp; evaluate</button>
        </section>

        <footer>Built with React, zxcvbn-ts and Framer Motion. Nothing is stored or transmitted.</footer>
      </main>
    </>
  )
}