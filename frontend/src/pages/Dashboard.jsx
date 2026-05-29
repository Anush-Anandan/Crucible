import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { getStats, getSessions } from '../api/crucible'
import StatCard from '../components/StatCard'
import SeverityBadge from '../components/SeverityBadge'

export default function Dashboard() {
  const [stats,    setStats]    = useState(null)
  const [sessions, setSessions] = useState([])
  const [loading,  setLoading]  = useState(true)
  const [error,    setError]    = useState(null)
  const navigate = useNavigate()

  useEffect(() => {
    Promise.all([getStats(), getSessions()])
      .then(([s, sess]) => { setStats(s.data.data); setSessions(sess.data.data) })
      .catch(err => setError(err.message))
      .finally(() => setLoading(false))
  }, [])

  if (loading) return <div className="loading">⚒ Loading Crucible...</div>
  if (error)   return (
    <div className="page">
      <div className="error-box">
        ✘ Cannot connect to Crucible API — is Flask running?<br />
        <code>cd ~/Crucible/backend && python3 main.py</code>
      </div>
    </div>
  )

  const bySev = stats?.by_severity || {}

  return (
    <div className="page">
      <h1 className="page-title">⚒ Dashboard</h1>
      <p className="page-subtitle">Crucible — Where raw findings are forged into detections</p>

      <div className="grid-4" style={{ marginBottom: '32px' }}>
        <StatCard title="Total Findings"  value={stats?.total_findings ?? 0}          subtitle="Across all sessions"      color="#6366F1" icon="🔍" />
        <StatCard title="SIGMA Rules"     value={stats?.sigma_rules_generated ?? 0}   subtitle="Ready to deploy"          color="#14B8A6" icon="📋" />
        <StatCard title="MITRE Mapped"    value={stats?.mitre_mapped ?? 0}            subtitle="ATT&CK techniques"        color="#F59E0B" icon="🗺" />
        <StatCard title="Need Review"     value={stats?.needs_review ?? 0}            subtitle="Analyst attention needed" color="#F97066" icon="⚠" />
      </div>

      {Object.keys(bySev).length > 0 && (
        <div className="card" style={{ marginBottom: '24px' }}>
          <h2 style={{ fontSize: '16px', fontWeight: '600', marginBottom: '16px' }}>Findings by Severity</h2>
          <div style={{ display: 'flex', gap: '12px', flexWrap: 'wrap' }}>
            {['Critical','High','Medium','Low','Informational'].filter(s => bySev[s]).map(sev => (
              <div key={sev} style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: '6px', background: '#0F172A', padding: '16px 24px', borderRadius: '10px', minWidth: '80px' }}>
                <span style={{ fontSize: '28px', fontWeight: '700' }}>{bySev[sev]}</span>
                <SeverityBadge severity={sev} />
              </div>
            ))}
          </div>
        </div>
      )}

      {stats?.top_techniques?.length > 0 && (
        <div className="card" style={{ marginBottom: '24px' }}>
          <h2 style={{ fontSize: '16px', fontWeight: '600', marginBottom: '16px' }}>Top MITRE ATT&CK Techniques</h2>
          {stats.top_techniques.map(t => (
            <div key={t.technique_id} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '10px 0', borderBottom: '1px solid #334155' }}>
              <div style={{ display: 'flex', gap: '12px', alignItems: 'center' }}>
                <span style={{ fontFamily: 'monospace', color: '#6366F1', fontWeight: '600', fontSize: '13px', background: 'rgba(99,102,241,0.1)', padding: '3px 8px', borderRadius: '6px' }}>{t.technique_id}</span>
                <span style={{ fontSize: '14px' }}>{t.technique_name}</span>
              </div>
              <span style={{ color: '#94A3B8', fontSize: '13px' }}>{t.count} finding{t.count > 1 ? 's' : ''}</span>
            </div>
          ))}
        </div>
      )}

      <div className="card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '16px' }}>
          <h2 style={{ fontSize: '16px', fontWeight: '600' }}>Scan Sessions</h2>
          <button className="btn btn-primary" onClick={() => navigate('/upload')}>+ New Scan</button>
        </div>
        {sessions.length === 0 ? (
          <div className="empty-state">
            <h3>No scans yet</h3>
            <p>Upload a Nmap or Burp file to get started</p>
            <button className="btn btn-primary" style={{ marginTop: '16px' }} onClick={() => navigate('/upload')}>Upload First Scan</button>
          </div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Session Name</th><th>Source</th><th>Findings</th><th>Status</th><th>Action</th></tr></thead>
              <tbody>
                {sessions.map(s => (
                  <tr key={s.id}>
                    <td style={{ fontWeight: '500' }}>{s.name}</td>
                    <td><span style={{ background: 'rgba(99,102,241,0.1)', color: '#6366F1', padding: '2px 8px', borderRadius: '20px', fontSize: '12px', fontWeight: '500' }}>{s.source}</span></td>
                    <td>{s.total_findings}</td>
                    <td><span style={{ color: s.status === 'complete' ? '#14B8A6' : '#F59E0B', fontSize: '13px' }}>{s.status === 'complete' ? '✔' : '⏳'} {s.status}</span></td>
                    <td><button className="btn btn-secondary" style={{ padding: '5px 12px', fontSize: '13px' }} onClick={() => navigate(`/findings?session_id=${s.id}`)}>View Findings</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  )
}
