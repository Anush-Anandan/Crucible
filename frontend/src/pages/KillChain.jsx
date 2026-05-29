import { useState, useEffect } from 'react'
import { useSearchParams } from 'react-router-dom'
import { buildKillChain, getSessions } from '../api/crucible'

const RISK_COLOUR = { Critical: '#DC2626', High: '#F97066', Medium: '#F59E0B', Low: '#14B8A6', Unknown: '#94A3B8' }

export default function KillChain() {
  const [params]    = useSearchParams()
  const [sessions,  setSessions]  = useState([])
  const [sessionId, setSessionId] = useState(params.get('session_id') || '')
  const [killchain, setKillchain] = useState(null)
  const [loading,   setLoading]   = useState(false)
  const [error,     setError]     = useState(null)

  useEffect(() => { getSessions().then(res => setSessions(res.data.data)).catch(() => {}) }, [])

  useEffect(() => {
    const sid = params.get('session_id')
    if (sid) { setSessionId(sid); handleBuild(sid) }
  }, [])

  const handleBuild = async (sid) => {
    const id = sid || sessionId
    if (!id) return setError('Select a session first')
    setError(null); setKillchain(null); setLoading(true)
    try {
      const res = await buildKillChain(id)
      setKillchain(res.data.killchain)
    } catch (err) {
      setError(err.response?.data?.error || err.message)
    } finally {
      setLoading(false)
    }
  }

  const riskColor = RISK_COLOUR[killchain?.overall_risk] || '#94A3B8'

  return (
    <div className="page">
      <h1 className="page-title">Kill Chain Builder</h1>
      <p className="page-subtitle">AI chains your findings into a realistic attack narrative</p>

      <div className="card" style={{ marginBottom: '24px' }}>
        <div style={{ display: 'flex', gap: '12px', alignItems: 'flex-end', flexWrap: 'wrap' }}>
          <div style={{ flex: 1 }}>
            <label style={{ display: 'block', marginBottom: '6px', fontSize: '13px', color: '#94A3B8' }}>Select Scan Session</label>
            <select value={sessionId} onChange={e => setSessionId(e.target.value)}
              style={{ width: '100%', background: '#0F172A', border: '1px solid #334155', borderRadius: '8px', padding: '10px 14px', color: '#F1F5F9', fontSize: '14px', outline: 'none' }}>
              <option value="">Select a session...</option>
              {sessions.map(s => <option key={s.id} value={s.id}>{s.name} ({s.total_findings} findings)</option>)}
            </select>
          </div>
          <button className="btn btn-primary" onClick={() => handleBuild()} disabled={loading || !sessionId} style={{ opacity: loading ? 0.7 : 1 }}>
            {loading ? '⚒ Building...' : '⚒ Build Kill Chain'}
          </button>
        </div>
      </div>

      {error   && <div className="error-box" style={{ marginBottom: '16px' }}>✘ {error}</div>}
      {loading && <div className="loading">⚒ AI is building your attack narrative...</div>}

      {killchain && (
        <div>
          <div className="card" style={{ marginBottom: '20px', borderLeft: `4px solid ${riskColor}` }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: '12px' }}>
              <div>
                <h2 style={{ fontSize: '20px', marginBottom: '6px' }}>{killchain.title}</h2>
                <p style={{ color: '#94A3B8', fontSize: '14px' }}>{killchain.target_summary}</p>
              </div>
              <div style={{ display: 'flex', gap: '12px', flexWrap: 'wrap' }}>
                <div style={{ textAlign: 'center' }}>
                  <p style={{ fontSize: '24px', fontWeight: '700', color: riskColor }}>{killchain.overall_risk}</p>
                  <p style={{ color: '#94A3B8', fontSize: '12px' }}>Overall Risk</p>
                </div>
                <div style={{ textAlign: 'center' }}>
                  <p style={{ fontSize: '24px', fontWeight: '700', color: '#6366F1' }}>{killchain.total_phases}</p>
                  <p style={{ color: '#94A3B8', fontSize: '12px' }}>Phases</p>
                </div>
                <div style={{ textAlign: 'center' }}>
                  <p style={{ fontSize: '16px', fontWeight: '600', color: '#F59E0B' }}>{killchain.estimated_time_to_compromise}</p>
                  <p style={{ color: '#94A3B8', fontSize: '12px' }}>Est. Time</p>
                </div>
              </div>
            </div>
            <p style={{ color: '#E2E8F0', fontSize: '14px', lineHeight: '1.6', marginTop: '16px', padding: '12px', background: '#0F172A', borderRadius: '8px' }}>
              {killchain.attack_summary}
            </p>
          </div>

          <h2 style={{ fontSize: '16px', fontWeight: '600', marginBottom: '16px' }}>Attack Phases</h2>
          {killchain.phases?.map((phase, i) => (
            <div key={i} style={{ display: 'flex', gap: '16px', marginBottom: '12px', alignItems: 'flex-start' }}>
              <div style={{ background: '#6366F1', color: 'white', width: '36px', height: '36px', borderRadius: '50%', display: 'flex', alignItems: 'center', justifyContent: 'center', fontWeight: '700', fontSize: '14px', flexShrink: 0, marginTop: '4px' }}>
                {phase.phase_number}
              </div>
              <div className="card" style={{ flex: 1, padding: '16px' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '10px', flexWrap: 'wrap', gap: '8px' }}>
                  <h3 style={{ fontSize: '15px', fontWeight: '600' }}>{phase.phase_name}</h3>
                  {phase.technique_id && (
                    <span style={{ background: 'rgba(99,102,241,0.15)', color: '#6366F1', padding: '3px 10px', borderRadius: '20px', fontSize: '12px', fontWeight: '600', fontFamily: 'monospace' }}>{phase.technique_id}</span>
                  )}
                </div>
                <div style={{ display: 'grid', gap: '8px', fontSize: '13px' }}>
                  {phase.finding_used      && <div style={{ display: 'flex', gap: '8px' }}><span style={{ color: '#94A3B8', minWidth: '130px' }}>Vulnerability:</span><span style={{ color: '#F97066' }}>{phase.finding_used}</span></div>}
                  {phase.attacker_action   && <div style={{ display: 'flex', gap: '8px' }}><span style={{ color: '#94A3B8', minWidth: '130px' }}>Attacker Action:</span><span>{phase.attacker_action}</span></div>}
                  {phase.attacker_goal     && <div style={{ display: 'flex', gap: '8px' }}><span style={{ color: '#94A3B8', minWidth: '130px' }}>Goal:</span><span>{phase.attacker_goal}</span></div>}
                  {phase.evidence_in_logs  && <div style={{ display: 'flex', gap: '8px' }}><span style={{ color: '#94A3B8', minWidth: '130px' }}>Log Evidence:</span><span style={{ color: '#14B8A6' }}>{phase.evidence_in_logs}</span></div>}
                  {phase.detection_opportunity && (
                    <div style={{ display: 'flex', gap: '8px', background: 'rgba(20,184,166,0.07)', padding: '8px', borderRadius: '6px', border: '1px solid rgba(20,184,166,0.2)' }}>
                      <span style={{ color: '#14B8A6', minWidth: '130px' }}>✔ Detect Here:</span>
                      <span style={{ color: '#14B8A6' }}>{phase.detection_opportunity}</span>
                    </div>
                  )}
                </div>
              </div>
            </div>
          ))}

          {killchain.defender_recommendations?.length > 0 && (
            <div className="card" style={{ marginTop: '20px' }}>
              <h3 style={{ fontSize: '14px', color: '#94A3B8', textTransform: 'uppercase', letterSpacing: '0.05em', marginBottom: '14px' }}>Defender Recommendations</h3>
              {killchain.defender_recommendations.map((rec, i) => (
                <div key={i} style={{ display: 'flex', gap: '10px', padding: '8px 0', borderBottom: '1px solid #1E293B', fontSize: '14px' }}>
                  <span style={{ color: '#14B8A6' }}>✔</span><span>{rec}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  )
}
