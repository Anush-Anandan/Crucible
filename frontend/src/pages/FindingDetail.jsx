import { useEffect, useState } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import { getFinding } from '../api/crucible'
import SeverityBadge from '../components/SeverityBadge'
import SigmaRule from '../components/SigmaRule'

function Section({ title, children }) {
  return (
    <div className="card" style={{ marginBottom: '16px' }}>
      <h3 style={{ fontSize: '14px', fontWeight: '600', color: '#94A3B8', textTransform: 'uppercase', letterSpacing: '0.05em', marginBottom: '16px' }}>{title}</h3>
      {children}
    </div>
  )
}

function Row({ label, value, mono }) {
  if (!value || value === 'unknown' || value === '') return null
  return (
    <div style={{ display: 'flex', gap: '16px', padding: '8px 0', borderBottom: '1px solid #1E293B', alignItems: 'flex-start' }}>
      <span style={{ color: '#94A3B8', fontSize: '13px', minWidth: '160px', flexShrink: 0 }}>{label}</span>
      <span style={{ color: '#F1F5F9', fontSize: '13px', fontFamily: mono ? 'monospace' : 'inherit', flex: 1 }}>{value}</span>
    </div>
  )
}

export default function FindingDetail() {
  const { id } = useParams()
  const navigate = useNavigate()
  const [finding, setFinding] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error,   setError]   = useState(null)

  useEffect(() => {
    getFinding(id)
      .then(res => setFinding(res.data.data))
      .catch(err => setError(err.message))
      .finally(() => setLoading(false))
  }, [id])

  if (loading)         return <div className="loading">⚒ Loading...</div>
  if (error || !finding) return <div className="page"><div className="error-box">✘ Finding not found</div></div>

  return (
    <div className="page">
      <button className="btn btn-secondary" style={{ marginBottom: '20px' }} onClick={() => navigate(-1)}>← Back</button>

      <div style={{ display: 'flex', gap: '16px', alignItems: 'flex-start', marginBottom: '24px', flexWrap: 'wrap' }}>
        <div style={{ flex: 1 }}>
          <h1 style={{ fontSize: '22px', fontWeight: '700', marginBottom: '6px' }}>{finding.vulnerability_type || finding.vulnerability_name}</h1>
          <p style={{ color: '#94A3B8', fontSize: '14px', fontFamily: 'monospace' }}>
            {finding.host_ip}{finding.port ? `:${finding.port}` : ''}{finding.service_name ? ` — ${finding.service_name}` : ''}
          </p>
        </div>
        <div style={{ display: 'flex', gap: '10px', alignItems: 'center' }}>
          <SeverityBadge severity={finding.severity} />
          {finding.cvss_score > 0 && (
            <span style={{ background: 'rgba(99,102,241,0.1)', color: '#6366F1', padding: '4px 12px', borderRadius: '20px', fontSize: '13px', fontWeight: '600' }}>CVSS {finding.cvss_score}</span>
          )}
        </div>
      </div>

      <Section title="Finding Details">
        <Row label="Vulnerability Type" value={finding.vulnerability_type} />
        <Row label="Source"             value={finding.source} />
        <Row label="Host IP"            value={finding.host_ip} mono />
        <Row label="Port"               value={finding.port} mono />
        <Row label="Service"            value={finding.service_name} />
        <Row label="Attack Vector"      value={finding.attack_vector} />
        <Row label="AI Confidence"      value={finding.ai_confidence} />
        <div style={{ padding: '8px 0' }}>
          <span style={{ color: '#94A3B8', fontSize: '13px' }}>Description</span>
          <p style={{ marginTop: '6px', color: '#E2E8F0', fontSize: '14px', lineHeight: '1.6' }}>{finding.description}</p>
        </div>
      </Section>

      <Section title="MITRE ATT&CK">
        <Row label="Technique ID"   value={finding.mitre_technique_id} mono />
        <Row label="Technique Name" value={finding.mitre_technique_name} />
        <Row label="Tactic"         value={finding.mitre_tactic} />
        <Row label="Valid"          value={finding.mitre_valid ? '✔ Validated' : '⚠ Not validated'} />
        {finding.mitre_url && <div style={{ padding: '8px 0' }}><a href={finding.mitre_url} target="_blank" rel="noreferrer" style={{ color: '#6366F1', fontSize: '13px' }}>View on MITRE ATT&CK →</a></div>}
      </Section>

      {finding.exploit_steps?.length > 0 && (
        <Section title="Exploit Steps">
          {finding.exploit_steps.map((step, i) => (
            <div key={i} style={{ display: 'flex', gap: '12px', padding: '8px 0', borderBottom: '1px solid #1E293B', alignItems: 'flex-start' }}>
              <span style={{ background: '#6366F1', color: 'white', width: '24px', height: '24px', borderRadius: '50%', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: '12px', fontWeight: '700', flexShrink: 0 }}>{i + 1}</span>
              <p style={{ color: '#E2E8F0', fontSize: '14px', lineHeight: '1.5' }}>{step}</p>
            </div>
          ))}
        </Section>
      )}

      {finding.indicators_of_compromise?.length > 0 && (
        <Section title="Indicators of Compromise">
          {finding.indicators_of_compromise.map((ioc, i) => (
            <div key={i} style={{ display: 'flex', gap: '10px', padding: '8px 0', borderBottom: '1px solid #1E293B', alignItems: 'flex-start' }}>
              <span style={{ color: '#14B8A6', marginTop: '2px' }}>→</span>
              <p style={{ color: '#E2E8F0', fontSize: '14px', lineHeight: '1.5' }}>{ioc}</p>
            </div>
          ))}
        </Section>
      )}

      {finding.remediation && (
        <Section title="Remediation">
          <p style={{ color: '#E2E8F0', fontSize: '14px', lineHeight: '1.6', background: 'rgba(20,184,166,0.05)', padding: '14px', borderRadius: '8px', border: '1px solid rgba(20,184,166,0.2)' }}>
            ✔ {finding.remediation}
          </p>
        </Section>
      )}

      <Section title="SIGMA Detection Rule">
        <SigmaRule rule={finding.sigma_rule} valid={finding.sigma_valid} />
      </Section>
    </div>
  )
}
