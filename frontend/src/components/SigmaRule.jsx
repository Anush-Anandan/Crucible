import { useState } from 'react'

export default function SigmaRule({ rule, valid }) {
  const [copied, setCopied] = useState(false)

  const copy = () => {
    navigator.clipboard.writeText(rule)
    setCopied(true)
    setTimeout(() => setCopied(false), 2000)
  }

  if (!rule) return (
    <div style={{ background: 'rgba(245,158,11,0.1)', border: '1px solid #F59E0B', borderRadius: '8px', padding: '16px', color: '#F59E0B', fontSize: '14px' }}>
      ⚠ No SIGMA rule generated for this finding
    </div>
  )

  return (
    <div style={{ position: 'relative' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', background: '#0F172A', padding: '10px 16px', borderRadius: '8px 8px 0 0', border: '1px solid #334155', borderBottom: 'none' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
          <span style={{ fontSize: '13px', color: '#94A3B8' }}>SIGMA Rule</span>
          {valid
            ? <span style={{ background: 'rgba(20,184,166,0.15)', color: '#14B8A6', padding: '2px 8px', borderRadius: '20px', fontSize: '11px', fontWeight: '600' }}>✔ Valid</span>
            : <span style={{ background: 'rgba(245,158,11,0.15)', color: '#F59E0B', padding: '2px 8px', borderRadius: '20px', fontSize: '11px' }}>⚠ Needs Review</span>
          }
        </div>
        <button onClick={copy} style={{ background: copied ? 'rgba(20,184,166,0.2)' : 'rgba(99,102,241,0.15)', color: copied ? '#14B8A6' : '#6366F1', border: 'none', padding: '5px 12px', borderRadius: '6px', cursor: 'pointer', fontSize: '12px', fontWeight: '500' }}>
          {copied ? '✔ Copied!' : 'Copy'}
        </button>
      </div>
      <pre style={{ background: '#0F172A', border: '1px solid #334155', borderRadius: '0 0 8px 8px', padding: '16px', overflowX: 'auto', fontSize: '13px', lineHeight: '1.6', color: '#E2E8F0', margin: 0, whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>
        {rule}
      </pre>
    </div>
  )
}
