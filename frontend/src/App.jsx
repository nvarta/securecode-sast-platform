import { useCallback, useEffect, useMemo, useState } from 'react'
import { api, getToken, setToken } from './api.js'

const SEVERITY_COLORS = {
  critical: '#ef4444',
  high: '#f97316',
  medium: '#eab308',
  low: '#3b82f6',
  info: '#64748b',
}

const LANGUAGES = [
  'python', 'javascript', 'typescript', 'java', 'cpp', 'c', 'csharp',
  'go', 'ruby', 'php', 'swift', 'kotlin', 'scala', 'vb',
]

function Badge({ children, tone = 'neutral' }) {
  return <span className={`badge badge-${tone}`}>{children}</span>
}

function SeverityBadge({ severity }) {
  return (
    <span className="sev" style={{ color: SEVERITY_COLORS[severity] || '#64748b', borderColor: SEVERITY_COLORS[severity] || '#64748b' }}>
      {severity}
    </span>
  )
}

/* -------------------------------------------------------------------------- */
/* Auth                                                                        */
/* -------------------------------------------------------------------------- */
function AuthScreen({ onAuthed }) {
  const [mode, setMode] = useState('login')
  const [form, setForm] = useState({ username: '', email: '', password: '', full_name: '' })
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  const submit = async (event) => {
    event.preventDefault()
    setBusy(true)
    setError('')
    try {
      const payload = mode === 'login'
        ? { username: form.username, password: form.password }
        : { username: form.username, email: form.email, password: form.password, full_name: form.full_name }
      const data = await (mode === 'login' ? api.login(payload) : api.register(payload))
      setToken(data.access_token)
      onAuthed(data.user)
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  const field = (key) => (event) => setForm((prev) => ({ ...prev, [key]: event.target.value }))

  return (
    <div className="auth-wrap">
      <form className="auth-card" onSubmit={submit}>
        <div className="auth-logo">
          <span className="logo-mark">▲</span>
          <div>
            <h1>SecureCode Analytics</h1>
            <p>Static application security, in seconds.</p>
          </div>
        </div>

        <div className="tabs">
          {['login', 'register'].map((m) => (
            <button key={m} type="button" className={mode === m ? 'tab active' : 'tab'} onClick={() => { setMode(m); setError('') }}>
              {m === 'login' ? 'Sign in' : 'Create account'}
            </button>
          ))}
        </div>

        {mode === 'register' && (
          <>
            <label>Full name <input value={form.full_name} onChange={field('full_name')} placeholder="Ada Lovelace" /></label>
            <label>Email <input type="email" value={form.email} onChange={field('email')} placeholder="you@company.com" required /></label>
          </>
        )}

        <label>Username <input value={form.username} onChange={field('username')} placeholder="username" required minLength={3} /></label>
        <label>Password <input type="password" value={form.password} onChange={field('password')} placeholder="••••••••" required minLength={8} /></label>

        {error && <div className="error-box">{error}</div>}
        <button className="btn btn-primary" disabled={busy}>{busy ? 'Working…' : mode === 'login' ? 'Sign in' : 'Create account'}</button>

        <p className="hint">The first account to register becomes the platform administrator.</p>
      </form>
    </div>
  )
}

/* -------------------------------------------------------------------------- */
/* Dashboard                                                                   */
/* -------------------------------------------------------------------------- */
function Dashboard({ user, onLogout }) {
  const [stats, setStats] = useState(null)
  const [scans, setScans] = useState([])
  const [languages, setLanguages] = useState(LANGUAGES)
  const [active, setActive] = useState(null)
  const [view, setView] = useState('scan')
  const [error, setError] = useState('')

  const loadStats = useCallback(async () => {
    try {
      const [statsData, scanData, langData] = await Promise.all([
        api.stats(),
        api.scans({ per_page: 50 }),
        api.languages(),
      ])
      setStats(statsData)
      setScans(scanData.scans || [])
      if (langData.languages) setLanguages(langData.languages)
    } catch (err) {
      setError(err.message)
    }
  }, [])

  useEffect(() => { loadStats() }, [loadStats])

  return (
    <div className="app">
      <header className="topbar">
        <div className="brand">
          <span className="logo-mark">▲</span>
          <strong>SecureCode</strong>
        </div>
        <nav className="nav">
          <button className={view === 'scan' ? 'nav-link active' : 'nav-link'} onClick={() => setView('scan')}>New scan</button>
          <button className={view === 'history' ? 'nav-link active' : 'nav-link'} onClick={() => setView('history')}>History</button>
          <a className="nav-link" href="/api/docs" target="_blank" rel="noreferrer">API docs</a>
        </nav>
        <div className="user-menu">
          <span className="user-chip">{user.username} <Badge tone="accent">{user.role}</Badge></span>
          <button className="btn btn-ghost" onClick={onLogout}>Sign out</button>
        </div>
      </header>

      <main className="main">
        {error && <div className="error-box">{error}</div>}

        <section className="stats-grid">
          <StatCard label="Scans" value={stats?.total_scans ?? '—'} sub={`${stats?.completed_scans ?? 0} completed`} />
          <StatCard label="Vulnerabilities" value={stats?.total_vulnerabilities ?? '—'} sub="across all scans" />
          <StatCard label="Critical" value={stats?.severity?.critical ?? '—'} sub="needs attention" tone="critical" />
          <StatCard label="Lines scanned" value={stats?.lines_scanned?.toLocaleString?.() ?? '—'} sub={`${stats?.languages_scanned?.length ?? 0} languages`} />
        </section>

        {view === 'scan' && (
          <ScanPanel languages={languages} onDone={(scan) => { loadStats(); setActive(scan) }} />
        )}

        {view === 'history' && (
          <HistoryPanel scans={scans} onOpen={setActive} onRefresh={loadStats} />
        )}

        {active && <ResultPanel scan={active} onClose={() => setActive(null)} />}
      </main>
    </div>
  )
}

function StatCard({ label, value, sub, tone }) {
  return (
    <div className={`stat-card ${tone ? `stat-${tone}` : ''}`}>
      <span className="stat-label">{label}</span>
      <span className="stat-value">{value}</span>
      <span className="stat-sub">{sub}</span>
    </div>
  )
}

/* -------------------------------------------------------------------------- */
/* Scan panel                                                                  */
/* -------------------------------------------------------------------------- */
function ScanPanel({ languages, onDone }) {
  const [mode, setMode] = useState('code')
  const [language, setLanguage] = useState('python')
  const [code, setCode] = useState('')
  const [file, setFile] = useState(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  const sample = `import sqlite3\nimport os\n\ndef lookup(conn, username):\n    cursor = conn.cursor()\n    cursor.execute("SELECT * FROM users WHERE name = '%s'" % username)\n    return cursor.fetchone()\n\ndef run(path):\n    os.system("cat " + path)\n`

  const submit = async (event) => {
    event.preventDefault()
    setBusy(true)
    setError('')
    try {
      const result = mode === 'code'
        ? await api.scanCode({ code, language, filename: `snippet.${language}` })
        : await api.upload(file, language)
      onDone(result)
      setCode('')
      setFile(null)
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <section className="panel">
      <div className="panel-head">
        <h2>New scan</h2>
        <div className="tabs">
          <button className={mode === 'code' ? 'tab active' : 'tab'} onClick={() => setMode('code')}>Paste code</button>
          <button className={mode === 'file' ? 'tab active' : 'tab'} onClick={() => setMode('file')}>Upload file</button>
        </div>
      </div>

      <form onSubmit={submit} className="scan-form">
        <div className="scan-row">
          <label className="grow">
            Language
            <select value={language} onChange={(e) => setLanguage(e.target.value)}>
              {languages.map((l) => <option key={l} value={l}>{l}</option>)}
            </select>
          </label>
          <button type="button" className="btn btn-ghost" onClick={() => setCode(sample)}>Load sample</button>
        </div>

        {mode === 'code' ? (
          <textarea value={code} onChange={(e) => setCode(e.target.value)} rows={12} placeholder="Paste source code to analyse…" spellCheck={false} required />
        ) : (
          <label className="dropzone">
            <input type="file" onChange={(e) => setFile(e.target.files[0])} required />
            <span>{file ? file.name : 'Choose a source file (.py, .js, .ts, .java, …)'}</span>
          </label>
        )}

        {error && <div className="error-box">{error}</div>}
        <div className="scan-actions">
          <button className="btn btn-primary" disabled={busy}>{busy ? 'Scanning…' : 'Run scan'}</button>
          <span className="hint">Scans run asynchronously; results appear below when ready.</span>
        </div>
      </form>
    </section>
  )
}

/* -------------------------------------------------------------------------- */
/* History                                                                     */
/* -------------------------------------------------------------------------- */
function HistoryPanel({ scans, onOpen, onRefresh }) {
  if (!scans.length) {
    return (
      <section className="panel empty">
        <p>No scans yet. Run your first scan to see results here.</p>
      </section>
    )
  }
  return (
    <section className="panel">
      <div className="panel-head">
        <h2>Scan history</h2>
        <button className="btn btn-ghost" onClick={onRefresh}>Refresh</button>
      </div>
      <table className="table">
        <thead>
          <tr>
            <th>Language</th>
            <th>File</th>
            <th>Status</th>
            <th>Findings</th>
            <th>Critical</th>
            <th>Created</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {scans.map((scan) => (
            <tr key={scan.scan_id}>
              <td><Badge tone="accent">{scan.language}</Badge></td>
              <td>{scan.filename || 'snippet'}</td>
              <td><StatusChip status={scan.status} /></td>
              <td>{scan.findings}</td>
              <td><span style={{ color: '#ef4444' }}>{scan.critical}</span></td>
              <td>{new Date(scan.created_at).toLocaleString()}</td>
              <td><button className="btn btn-ghost" onClick={() => onOpen(scan)}>View</button></td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  )
}

function StatusChip({ status }) {
  const tone = { completed: 'ok', running: 'accent', pending: 'neutral', failed: 'critical', cancelled: 'neutral' }[status] || 'neutral'
  return <Badge tone={tone}>{status}</Badge>
}

/* -------------------------------------------------------------------------- */
/* Result panel                                                                */
/* -------------------------------------------------------------------------- */
function ResultPanel({ scan, onClose }) {
  const [detail, setDetail] = useState(scan)
  const [loading, setLoading] = useState(scan.status === 'pending' || scan.status === 'running')

  useEffect(() => {
    if (!(scan.status === 'pending' || scan.status === 'running')) return
    let cancelled = false
    const poll = async () => {
      const data = await api.getScan(scan.scan_id)
      if (cancelled) return
      setDetail(data)
      if (data.status === 'completed' || data.status === 'failed') setLoading(false)
    }
    const timer = setInterval(poll, 1500)
    return () => { cancelled = true; clearInterval(timer) }
  }, [scan])

  const summary = detail.summary || {}
  const vulns = detail.vulnerabilities || []

  return (
    <section className="panel result">
      <div className="panel-head">
        <h2>Scan result</h2>
        <button className="btn btn-ghost" onClick={onClose}>Close</button>
      </div>

      <div className="result-meta">
        <span><Badge tone="accent">{detail.language}</Badge></span>
        <span>{detail.filename || 'snippet'}</span>
        <span>{detail.lines_scanned} lines</span>
        <StatusChip status={detail.status} />
        {detail.duration_seconds != null && <span>{detail.duration_seconds}s</span>}
      </div>

      {loading && <div className="loading">Scan in progress…</div>}

      {!loading && (
        <>
          <div className="sev-grid">
            {['critical', 'high', 'medium', 'low'].map((s) => (
              <div key={s} className="sev-cell" style={{ borderColor: SEVERITY_COLORS[s] }}>
                <span className="sev-num" style={{ color: SEVERITY_COLORS[s] }}>{summary[s] || 0}</span>
                <span className="sev-name">{s}</span>
              </div>
            ))}
          </div>

          {vulns.length === 0 && <p className="empty-note">No vulnerabilities detected. 🎉</p>}

          <ul className="vuln-list">
            {vulns.map((v) => (
              <li key={v.id} className="vuln">
                <div className="vuln-head">
                  <SeverityBadge severity={v.severity} />
                  <strong>{v.type}</strong>
                  {v.cwe_id && <span className="cwe">{v.cwe_id}</span>}
                  <span className="vuln-rule">{v.rule_id}</span>
                  <span className="vuln-loc">{v.file_path}:{v.line_number}</span>
                </div>
                <p className="vuln-title">{v.title}</p>
                <p className="vuln-desc">{v.description}</p>
                <pre className="vuln-snippet"><code>{v.code_snippet}</code></pre>
                <p className="vuln-fix"><strong>Fix:</strong> {v.recommendation}</p>
              </li>
            ))}
          </ul>
        </>
      )}
    </section>
  )
}

/* -------------------------------------------------------------------------- */
export default function App() {
  const [user, setUser] = useState(null)
  const [booting, setBooting] = useState(true)

  useEffect(() => {
    if (!getToken()) { setBooting(false); return }
    api.me()
      .then(setUser)
      .catch(() => setToken(null))
      .finally(() => setBooting(false))
  }, [])

  const logout = () => { setToken(null); setUser(null) }

  if (booting) return <div className="boot">Loading…</div>
  if (!user) return <AuthScreen onAuthed={setUser} />
  return <Dashboard user={user} onLogout={logout} />
}
