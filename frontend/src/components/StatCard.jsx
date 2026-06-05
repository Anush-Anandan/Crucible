export default function StatCard({ title, value, subtitle, color='#6366F1', icon }) {
  return (
    <div style={{
      background:   'linear-gradient(135deg, #0F1923 0%, #0C1220 100%)',
      border:       `1px solid rgba(255,255,255,0.06)`,
      borderRadius: '14px',
      padding:      '22px',
      position:     'relative',
      overflow:     'hidden',
      transition:   'transform 0.2s, box-shadow 0.2s',
      cursor:       'default',
    }}
    onMouseEnter={e => {
      e.currentTarget.style.transform='translateY(-3px)'
      e.currentTarget.style.boxShadow=`0 12px 40px ${color}22`
      e.currentTarget.style.borderColor=`${color}44`
    }}
    onMouseLeave={e => {
      e.currentTarget.style.transform='translateY(0)'
      e.currentTarget.style.boxShadow='none'
      e.currentTarget.style.borderColor='rgba(255,255,255,0.06)'
    }}>

      {/* glow orb */}
      <div style={{
        position: 'absolute', top: '-20px', right: '-20px',
        width: '80px', height: '80px',
        borderRadius: '50%',
        background: `radial-gradient(circle, ${color}30, transparent 70%)`,
        pointerEvents: 'none',
      }} />

      {/* top accent line */}
      <div style={{
        position: 'absolute', top: 0, left: '22px', right: '22px',
        height: '1.5px',
        background: `linear-gradient(90deg, transparent, ${color}80, transparent)`,
      }} />

      <div style={{ display:'flex', justifyContent:'space-between', alignItems:'flex-start', marginBottom:'14px' }}>
        <p style={{
          fontFamily: 'Instrument Sans, sans-serif',
          fontSize: '12px', fontWeight: '500',
          color: '#475569',
          textTransform: 'uppercase',
          letterSpacing: '0.08em',
        }}>
          {title}
        </p>
        {icon && (
          <span style={{
            fontSize: '18px',
            background: `rgba(${color === '#6366F1' ? '99,102,241' : color === '#2DD4BF' ? '45,212,191' : color === '#FBBF24' ? '251,191,36' : '251,113,133'},0.12)`,
            padding: '6px',
            borderRadius: '8px',
            lineHeight: '1',
          }}>
            {icon}
          </span>
        )}
      </div>

      <p style={{
        fontFamily: 'Syne, sans-serif',
        fontSize: '38px', fontWeight: '800',
        color,
        lineHeight: '1',
        marginBottom: '6px',
        letterSpacing: '-0.03em',
      }}>
        {value ?? '—'}
      </p>

      {subtitle && (
        <p style={{
          fontFamily: 'JetBrains Mono, monospace',
          fontSize: '11px', color: '#334155',
        }}>
          {subtitle}
        </p>
      )}
    </div>
  )
}
