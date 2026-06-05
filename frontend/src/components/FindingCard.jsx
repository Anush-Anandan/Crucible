import { useNavigate } from 'react-router-dom'
import SeverityBadge from './SeverityBadge'

export default function FindingCard({ finding }) {
  const navigate = useNavigate()
  const sevColors = { Critical:'#FB7185', High:'#FB923C', Medium:'#FBBF24', Low:'#2DD4BF', Informational:'#818CF8' }
  const col = sevColors[finding.severity] || '#6366F1'

  return (
    <div
      onClick={() => navigate(`/findings/${finding.id}`)}
      style={{
        background:   '#0F1923',
        border:       '1px solid rgba(255,255,255,0.06)',
        borderRadius: '14px',
        padding:      '18px 20px',
        cursor:       'pointer',
        transition:   'all 0.2s',
        position:     'relative',
        overflow:     'hidden',
      }}
      onMouseEnter={e => {
        e.currentTarget.style.borderColor=`${col}44`
        e.currentTarget.style.transform='translateY(-2px)'
        e.currentTarget.style.boxShadow=`0 8px 30px ${col}15`
      }}
      onMouseLeave={e => {
        e.currentTarget.style.borderColor='rgba(255,255,255,0.06)'
        e.currentTarget.style.transform='translateY(0)'
        e.currentTarget.style.boxShadow='none'
      }}
    >
      {/* left accent bar */}
      <div style={{
        position:'absolute', left:0, top:'20%', bottom:'20%',
        width:'3px', borderRadius:'0 3px 3px 0',
        background:`linear-gradient(180deg, ${col}, transparent)`,
      }}/>

      <div style={{ display:'flex', justifyContent:'space-between', alignItems:'flex-start', marginBottom:'10px', gap:'10px' }}>
        <p style={{
          fontFamily: 'Syne, sans-serif',
          fontWeight: '600', fontSize: '15px',
          color: '#E2E8F0', flex: 1, lineHeight: '1.3',
          letterSpacing: '-0.01em',
        }}>
          {finding.vulnerability_type || finding.vulnerability_name || 'Unknown'}
        </p>
        <SeverityBadge severity={finding.severity} />
      </div>

      <p style={{
        fontFamily: 'JetBrains Mono, monospace',
        fontSize: '12px', color: '#475569',
        marginBottom: '12px',
      }}>
        {finding.host_ip}
        {finding.port && finding.port !== 'unknown' ? `:${finding.port}` : ''}
        {finding.service_name && finding.service_name !== 'unknown' ? ` · ${finding.service_name}` : ''}
      </p>

      <div style={{ display:'flex', gap:'6px', flexWrap:'wrap' }}>
        {finding.mitre_technique_id && (
          <span style={{
            background:'rgba(99,102,241,0.1)', color:'#818CF8',
            border:'1px solid rgba(99,102,241,0.2)',
            padding:'2px 9px', borderRadius:'6px',
            fontSize:'11px', fontFamily:'JetBrains Mono,monospace', fontWeight:'500',
          }}>
            {finding.mitre_technique_id}
          </span>
        )}
        {finding.mitre_tactic && (
          <span style={{
            background:'rgba(255,255,255,0.04)', color:'#475569',
            border:'1px solid rgba(255,255,255,0.06)',
            padding:'2px 9px', borderRadius:'6px', fontSize:'11px',
          }}>
            {finding.mitre_tactic}
          </span>
        )}
        {finding.sigma_valid && (
          <span style={{
            background:'rgba(45,212,191,0.1)', color:'#2DD4BF',
            border:'1px solid rgba(45,212,191,0.2)',
            padding:'2px 9px', borderRadius:'6px',
            fontSize:'11px', fontFamily:'JetBrains Mono,monospace',
          }}>
            ✦ SIGMA
          </span>
        )}
        {finding.needs_review && (
          <span style={{
            background:'rgba(251,191,36,0.1)', color:'#FBBF24',
            border:'1px solid rgba(251,191,36,0.2)',
            padding:'2px 9px', borderRadius:'6px', fontSize:'11px',
          }}>
            ⚠ Review
          </span>
        )}
      </div>

      {finding.cvss_score > 0 && (
        <div style={{ marginTop:'10px', display:'flex', alignItems:'center', gap:'6px' }}>
          <span style={{ fontFamily:'JetBrains Mono,monospace', fontSize:'10px', color:'#334155' }}>CVSS</span>
          <div style={{ flex:1, height:'3px', background:'rgba(255,255,255,0.04)', borderRadius:'99px', overflow:'hidden' }}>
            <div style={{ width:`${(finding.cvss_score/10)*100}%`, height:'100%', background:`linear-gradient(90deg, ${col}, ${col}99)`, borderRadius:'99px' }}/>
          </div>
          <span style={{ fontFamily:'Syne,sans-serif', fontSize:'12px', fontWeight:'700', color:col }}>
            {finding.cvss_score}
          </span>
        </div>
      )}
    </div>
  )
}
