import { useNavigate } from 'react-router-dom'
import SeverityBadge from './SeverityBadge'

export default function FindingCard({ finding }) {
  const navigate = useNavigate()
  return (
    <div
      onClick={() => navigate(`/findings/${finding.id}`)}
      style={{
        background: '#1E293B', border: '1px solid #334155',
        borderRadius: '12px', padding: '16px 20px',
        cursor: 'pointer', transition: 'all 0.2s',
      }}
      onMouseEnter={e => { e.currentTarget.style.borderColor = '#6366F1'; e.currentTarget.style.transform = 'translateY(-2px)' }}
      onMouseLeave={e => { e.currentTarget.style.borderColor = '#334155'; e.currentTarget.style.transform = 'translateY(0)' }}
    >
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '10px', gap: '12px' }}>
        <p style={{ fontWeight: '600', fontSize: '15px', color: '#F1F5F9', flex: 1 }}>
          {finding.vulnerability_type || finding.vulnerability_name || 'Unknown'}
        </p>
        <SeverityBadge severity={finding.severity} />
      </div>
      <p style={{ color: '#94A3B8', fontSize: '13px', marginBottom: '10px', fontFamily: 'monospace' }}>
        {finding.host_ip}{finding.port && finding.port !== 'unknown' ? `:${finding.port}` : ''}
        {finding.service_name && finding.service_name !== 'unknown' ? ` — ${finding.service_name}` : ''}
      </p>
      <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
        {finding.mitre_technique_id && (
          <span style={{ background: 'rgba(99,102,241,0.15)', color: '#6366F1', padding: '3px 10px', borderRadius: '20px', fontSize: '11px', fontWeight: '600', fontFamily: 'monospace' }}>
            {finding.mitre_technique_id}
          </span>
        )}
        {finding.mitre_tactic && (
          <span style={{ background: 'rgba(148,163,184,0.1)', color: '#94A3B8', padding: '3px 10px', borderRadius: '20px', fontSize: '11px' }}>
            {finding.mitre_tactic}
          </span>
        )}
        {finding.sigma_valid && (
          <span style={{ background: 'rgba(20,184,166,0.15)', color: '#14B8A6', padding: '3px 10px', borderRadius: '20px', fontSize: '11px', fontWeight: '600' }}>
            ✔ SIGMA
          </span>
        )}
        {finding.needs_review && (
          <span style={{ background: 'rgba(245,158,11,0.15)', color: '#F59E0B', padding: '3px 10px', borderRadius: '20px', fontSize: '11px' }}>
            ⚠ Review
          </span>
        )}
      </div>
      {finding.cvss_score > 0 && (
        <p style={{ color: '#94A3B8', fontSize: '12px', marginTop: '10px' }}>
          CVSS: <span style={{ color: '#F1F5F9', fontWeight: '600' }}>{finding.cvss_score}</span>
        </p>
      )}
    </div>
  )
}
