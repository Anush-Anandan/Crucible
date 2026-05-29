import { useEffect, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { getFindings } from '../api/crucible'
import FindingCard from '../components/FindingCard'

const SEVERITIES = ['All','Critical','High','Medium','Low','Informational']

export default function Findings() {
  const [findings,  setFindings]  = useState([])
  const [filtered,  setFiltered]  = useState([])
  const [loading,   setLoading]   = useState(true)
  const [error,     setError]     = useState(null)
  const [sevFilter, setSevFilter] = useState('All')
  const [search,    setSearch]    = useState('')
  const [params] = useSearchParams()
  const sessionId = params.get('session_id')

  useEffect(() => {
    getFindings(sessionId)
      .then(res => { setFindings(res.data.data); setFiltered(res.data.data) })
      .catch(err => setError(err.message))
      .finally(() => setLoading(false))
  }, [sessionId])

  useEffect(() => {
    let out = findings
    if (sevFilter !== 'All') out = out.filter(f => f.severity === sevFilter)
    if (search) out = out.filter(f => JSON.stringify(f).toLowerCase().includes(search.toLowerCase()))
    setFiltered(out)
  }, [sevFilter, search, findings])

  if (loading) return <div className="loading">⚒ Loading findings...</div>
  if (error)   return <div className="page"><div className="error-box">✘ {error}</div></div>

  return (
    <div className="page">
      <h1 className="page-title">Findings</h1>
      <p className="page-subtitle">{filtered.length} finding{filtered.length !== 1 ? 's' : ''}{sessionId ? ' in this session' : ' total'}</p>

      <div style={{ display: 'flex', gap: '12px', marginBottom: '24px', flexWrap: 'wrap', alignItems: 'center' }}>
        <input value={search} onChange={e => setSearch(e.target.value)} placeholder="Search findings..."
          style={{ background: '#1E293B', border: '1px solid #334155', borderRadius: '8px', padding: '8px 14px', color: '#F1F5F9', fontSize: '14px', width: '240px', outline: 'none' }} />
        <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
          {SEVERITIES.map(s => (
            <button key={s} onClick={() => setSevFilter(s)}
              style={{ padding: '6px 14px', borderRadius: '20px', border: 'none', cursor: 'pointer', fontSize: '13px', background: sevFilter === s ? '#6366F1' : '#1E293B', color: sevFilter === s ? 'white' : '#94A3B8' }}>
              {s}
            </button>
          ))}
        </div>
      </div>

      {filtered.length === 0 ? (
        <div className="empty-state"><h3>No findings found</h3><p>Try changing the filters or upload a new scan</p></div>
      ) : (
        <div className="grid-2">{filtered.map(f => <FindingCard key={f.id} finding={f} />)}</div>
      )}
    </div>
  )
}
