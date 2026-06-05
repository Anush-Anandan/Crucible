const MAP = {
  Critical:      { bg:'rgba(251,113,133,0.12)', color:'#FB7185', border:'rgba(251,113,133,0.3)' },
  High:          { bg:'rgba(251,146,60,0.12)',  color:'#FB923C', border:'rgba(251,146,60,0.3)'  },
  Medium:        { bg:'rgba(251,191,36,0.12)',  color:'#FBBF24', border:'rgba(251,191,36,0.3)'  },
  Low:           { bg:'rgba(45,212,191,0.12)',  color:'#2DD4BF', border:'rgba(45,212,191,0.3)'  },
  Informational: { bg:'rgba(99,102,241,0.12)',  color:'#818CF8', border:'rgba(99,102,241,0.3)'  },
  Unknown:       { bg:'rgba(71,85,105,0.12)',   color:'#64748B', border:'rgba(71,85,105,0.3)'   },
}

export default function SeverityBadge({ severity }) {
  const s = MAP[severity] || MAP.Unknown
  return (
    <span style={{
      background:   s.bg,
      color:        s.color,
      border:       `1px solid ${s.border}`,
      padding:      '3px 10px',
      borderRadius: '99px',
      fontSize:     '11px',
      fontFamily:   'JetBrains Mono, monospace',
      fontWeight:   '500',
      letterSpacing:'0.04em',
      whiteSpace:   'nowrap',
    }}>
      {severity || 'Unknown'}
    </span>
  )
}
