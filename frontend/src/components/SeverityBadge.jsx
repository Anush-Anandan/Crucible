const COLOURS = {
  Critical:      { bg: 'rgba(220,38,38,0.15)',   color: '#DC2626' },
  High:          { bg: 'rgba(249,112,102,0.15)',  color: '#F97066' },
  Medium:        { bg: 'rgba(245,158,11,0.15)',   color: '#F59E0B' },
  Low:           { bg: 'rgba(20,184,166,0.15)',   color: '#14B8A6' },
  Informational: { bg: 'rgba(99,102,241,0.15)',   color: '#6366F1' },
  Unknown:       { bg: 'rgba(148,163,184,0.15)',  color: '#94A3B8' },
}

export default function SeverityBadge({ severity }) {
  const style = COLOURS[severity] || COLOURS.Unknown
  return (
    <span style={{
      background:   style.bg,
      color:        style.color,
      padding:      '3px 10px',
      borderRadius: '20px',
      fontSize:     '12px',
      fontWeight:   '600',
      whiteSpace:   'nowrap',
    }}>
      {severity || 'Unknown'}
    </span>
  )
}
