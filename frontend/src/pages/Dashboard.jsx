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
      .then(([s, ss]) => { setStats(s.data.data); setSessions(ss.data.data) })
      .catch(err => setError(err.message))
      .finally(() => setLoading(false))
  }, [])

  if (loading) return <div className="loading">Forging dashboard</div>

  if (error) return (
    <div className="page">
      <div className="error-box">
        <strong>Cannot connect to Crucible API</strong><br/>
        Make sure Flask is running:<br/>
        <code style={{fontFamily:'JetBrains Mono,monospace',fontSize:'12px'}}>
          cd ~/Crucible/backend && source venv/bin/activate && python3 main.py
        </code>
      </div>
    </div>
  )

  const bySev = stats?.by_severity || {}
  const sevList = ['Critical','High','Medium','Low','Informational'].filter(s=>bySev[s])
  const sevColors = { Critical:'#FB7185', High:'#FB923C', Medium:'#FBBF24', Low:'#2DD4BF', Informational:'#818CF8' }

  return (
    <div className="page fade-up">

      {/* Hero header */}
      <div style={{
        marginBottom: '36px',
        padding:      '36px',
        background:   'linear-gradient(135deg, #0C1220 0%, #0F1923 50%, #0A0F1A 100%)',
        borderRadius: '18px',
        border:       '1px solid rgba(99,102,241,0.15)',
        position:     'relative',
        overflow:     'hidden',
      }}>
        {/* Background glow */}
        <div style={{
          position:'absolute', top:'-40%', right:'-10%',
          width:'500px', height:'500px',
          background:'radial-gradient(circle, rgba(99,102,241,0.08) 0%, transparent 70%)',
          pointerEvents:'none',
        }}/>
        <div style={{
          position:'absolute', bottom:'-30%', left:'-5%',
          width:'300px', height:'300px',
          background:'radial-gradient(circle, rgba(45,212,191,0.06) 0%, transparent 70%)',
          pointerEvents:'none',
        }}/>

        <div style={{ position:'relative', display:'flex', alignItems:'center', justifyContent:'space-between', flexWrap:'wrap', gap:'20px' }}>
          <div>
            <div style={{ display:'flex', alignItems:'center', gap:'12px', marginBottom:'10px' }}>
              <div style={{
                width:'44px', height:'44px',
                background:'linear-gradient(135deg, #6366F1, #818CF8)',
                borderRadius:'12px',
                display:'flex', alignItems:'center', justifyContent:'center',
                fontSize:'22px',
                boxShadow:'0 0 24px rgba(99,102,241,0.4)',
              }}>⚒</div>
              <div>
                <h1 style={{
                  fontFamily:'Syne,sans-serif', fontSize:'32px',
                  fontWeight:'800', letterSpacing:'-0.04em',
                  background:'linear-gradient(90deg, #F1F5F9 0%, #818CF8 60%, #2DD4BF 100%)',
                  WebkitBackgroundClip:'text', WebkitTextFillColor:'transparent',
                  lineHeight:'1.1',
                }}>
                  Crucible
                </h1>
                <p style={{
                  fontFamily:'JetBrains Mono,monospace', fontSize:'11px',
                  color:'#2DD4BF', letterSpacing:'0.1em',
                }}>
                  WHERE RAW FINDINGS ARE FORGED INTO DETECTIONS
                </p>
              </div>
            </div>
            <p style={{
              fontFamily:'Instrument Sans,sans-serif',
              fontSize:'15px', color:'#64748B', maxWidth:'480px', lineHeight:'1.6',
            }}>
              AI-powered platform that converts penetration testing findings into
              SIGMA rules, MITRE ATT&CK mappings, and SOC playbooks — automatically.
            </p>
          </div>
          <button className="btn btn-primary" onClick={() => navigate('/upload')}
            style={{ fontSize:'15px', padding:'12px 28px', borderRadius:'10px' }}>
            + New Scan
          </button>
        </div>
      </div>

      {/* Stat cards */}
      <div className="grid-4" style={{ marginBottom:'28px' }}>
        <StatCard title="Total Findings"  value={stats?.total_findings??0}        subtitle="across all sessions"   color="#6366F1" icon="🔍"/>
        <StatCard title="SIGMA Rules"     value={stats?.sigma_rules_generated??0} subtitle="ready to deploy"       color="#2DD4BF" icon="⚡"/>
        <StatCard title="MITRE Mapped"    value={stats?.mitre_mapped??0}          subtitle="ATT&CK techniques"     color="#FBBF24" icon="🗺"/>
        <StatCard title="Need Review"     value={stats?.needs_review??0}          subtitle="analyst attention"     color="#FB7185" icon="⚠"/>
      </div>

      <div style={{ display:'grid', gridTemplateColumns:'1fr 1fr', gap:'20px', marginBottom:'28px' }}>

        {/* Severity breakdown */}
        {sevList.length > 0 && (
          <div className="card">
            <h2 style={{
              fontFamily:'Syne,sans-serif', fontSize:'16px', fontWeight:'700',
              letterSpacing:'-0.02em', marginBottom:'18px', color:'#E2E8F0',
            }}>
              Severity Breakdown
            </h2>
            <div style={{ display:'flex', flexDirection:'column', gap:'10px' }}>
              {sevList.map(sev => {
                const count = bySev[sev]
                const total = stats?.total_findings || 1
                const pct   = Math.round((count/total)*100)
                const col   = sevColors[sev]
                return (
                  <div key={sev}>
                    <div style={{ display:'flex', justifyContent:'space-between', marginBottom:'5px' }}>
                      <span style={{ fontFamily:'Instrument Sans,sans-serif', fontSize:'13px', color:'#94A3B8' }}>{sev}</span>
                      <span style={{ fontFamily:'Syne,sans-serif', fontSize:'13px', fontWeight:'700', color:col }}>{count}</span>
                    </div>
                    <div style={{ height:'5px', background:'rgba(255,255,255,0.04)', borderRadius:'99px', overflow:'hidden' }}>
                      <div style={{
                        width:`${pct}%`, height:'100%',
                        background:`linear-gradient(90deg, ${col}, ${col}88)`,
                        borderRadius:'99px',
                        transition:'width 1s ease',
                      }}/>
                    </div>
                  </div>
                )
              })}
            </div>
          </div>
        )}

        {/* Top MITRE techniques */}
        {stats?.top_techniques?.length > 0 && (
          <div className="card">
            <h2 style={{
              fontFamily:'Syne,sans-serif', fontSize:'16px', fontWeight:'700',
              letterSpacing:'-0.02em', marginBottom:'18px', color:'#E2E8F0',
            }}>
              Top ATT&CK Techniques
            </h2>
            <div style={{ display:'flex', flexDirection:'column', gap:'12px' }}>
              {stats.top_techniques.map((t,i) => (
                <div key={t.technique_id} style={{
                  display:'flex', alignItems:'center', gap:'12px',
                  padding:'10px 12px',
                  background:'rgba(255,255,255,0.03)',
                  borderRadius:'8px',
                  border:'1px solid rgba(255,255,255,0.05)',
                }}>
                  <span style={{
                    fontFamily:'Syne,sans-serif', fontSize:'11px', fontWeight:'700',
                    color:'#334155', minWidth:'20px', textAlign:'center',
                  }}>
                    {i+1}
                  </span>
                  <span style={{
                    fontFamily:'JetBrains Mono,monospace', fontSize:'12px',
                    color:'#6366F1', fontWeight:'500',
                    background:'rgba(99,102,241,0.1)',
                    padding:'2px 8px', borderRadius:'5px',
                    flexShrink:0,
                  }}>
                    {t.technique_id}
                  </span>
                  <span style={{ flex:1, fontSize:'13px', color:'#94A3B8', overflow:'hidden', textOverflow:'ellipsis', whiteSpace:'nowrap' }}>
                    {t.technique_name}
                  </span>
                  <span style={{
                    fontFamily:'Syne,sans-serif', fontSize:'12px',
                    fontWeight:'700', color:'#2DD4BF',
                    flexShrink:0,
                  }}>
                    {t.count}
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* Sessions table */}
      <div className="card">
        <div style={{ display:'flex', justifyContent:'space-between', alignItems:'center', marginBottom:'18px' }}>
          <h2 style={{
            fontFamily:'Syne,sans-serif', fontSize:'16px', fontWeight:'700',
            letterSpacing:'-0.02em', color:'#E2E8F0',
          }}>
            Scan Sessions
          </h2>
          <button className="btn btn-primary" onClick={() => navigate('/upload')}
            style={{ fontSize:'13px', padding:'7px 16px' }}>
            + New Scan
          </button>
        </div>

        {sessions.length === 0 ? (
          <div className="empty-state">
            <div style={{ fontSize:'40px', marginBottom:'14px' }}>⚒</div>
            <h3>No scans forged yet</h3>
            <p style={{ marginBottom:'20px' }}>Upload a Nmap or Burp file to get started</p>
            <button className="btn btn-primary" onClick={() => navigate('/upload')}>
              Upload First Scan
            </button>
          </div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Session</th>
                  <th>Source</th>
                  <th>Findings</th>
                  <th>Status</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {sessions.map(s => (
                  <tr key={s.id}>
                    <td style={{ fontFamily:'Instrument Sans,sans-serif', fontWeight:'500', color:'#E2E8F0' }}>
                      {s.name}
                    </td>
                    <td>
                      <span style={{
                        background:'rgba(99,102,241,0.1)', color:'#818CF8',
                        border:'1px solid rgba(99,102,241,0.2)',
                        padding:'3px 10px', borderRadius:'6px',
                        fontFamily:'JetBrains Mono,monospace', fontSize:'11px',
                      }}>
                        {s.source}
                      </span>
                    </td>
                    <td style={{ fontFamily:'Syne,sans-serif', fontWeight:'700', color:'#E2E8F0' }}>
                      {s.total_findings}
                    </td>
                    <td>
                      <span style={{
                        color: s.status==='complete' ? '#2DD4BF' : '#FBBF24',
                        fontFamily:'JetBrains Mono,monospace', fontSize:'12px',
                      }}>
                        {s.status==='complete' ? '✦' : '◌'} {s.status}
                      </span>
                    </td>
                    <td>
                      <button className="btn btn-ghost"
                        style={{ fontSize:'12px', padding:'5px 12px' }}
                        onClick={() => navigate(`/findings?session_id=${s.id}`)}>
                        View →
                      </button>
                    </td>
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
