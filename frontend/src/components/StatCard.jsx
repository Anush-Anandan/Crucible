export default function StatCard({ title, value, subtitle, color = '#6366F1', icon }) {
  return (
    <div style={{
      background:   '#1E293B',
      border:       '1px solid #334155',
      borderRadius: '12px',
      padding:      '20px',
      borderLeft:   `4px solid ${color}`,
    }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '12px' }}>
        <p style={{ color: '#94A3B8', fontSize: '13px', fontWeight: '500' }}>{title}</p>
        {icon && <span style={{ color, fontSize: '20px' }}>{icon}</span>}
      </div>
      <p style={{ fontSize: '32px', fontWeight: '700', color, lineHeight: '1', marginBottom: '6px' }}>
        {value ?? '—'}
      </p>
      {subtitle && <p style={{ color: '#94A3B8', fontSize: '12px' }}>{subtitle}</p>}
    </div>
  )
}
