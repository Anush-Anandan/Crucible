import { Link, useLocation } from 'react-router-dom'

const LINKS = [
  { to: '/',          label: 'Dashboard'  },
  { to: '/upload',    label: 'Upload'     },
  { to: '/findings',  label: 'Findings'   },
  { to: '/killchain', label: 'Kill Chain' },
]

export default function Navbar() {
  const { pathname } = useLocation()
  return (
    <nav style={{
      background: '#0F172A', borderBottom: '1px solid #334155',
      padding: '0 24px', display: 'flex', alignItems: 'center',
      height: '60px', gap: '32px', position: 'sticky', top: 0, zIndex: 100,
    }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
        <span style={{ fontSize: '20px' }}>⚒</span>
        <div>
          <p style={{ fontWeight: '700', fontSize: '16px', color: '#F1F5F9', lineHeight: '1.2' }}>Crucible</p>
          <p style={{ fontSize: '10px', color: '#6366F1', lineHeight: '1' }}>Where raw findings are forged into detections</p>
        </div>
      </div>
      <div style={{ display: 'flex', gap: '4px', marginLeft: '16px' }}>
        {LINKS.map(link => {
          const active = pathname === link.to
          return (
            <Link key={link.to} to={link.to} style={{
              padding: '6px 14px', borderRadius: '8px', fontSize: '14px',
              fontWeight: active ? '600' : '400',
              color: active ? '#6366F1' : '#94A3B8',
              background: active ? 'rgba(99,102,241,0.1)' : 'transparent',
              textDecoration: 'none', transition: 'all 0.15s',
            }}>
              {link.label}
            </Link>
          )
        })}
      </div>
      <div style={{ marginLeft: 'auto', display: 'flex', alignItems: 'center', gap: '6px' }}>
        <div style={{ width: '8px', height: '8px', borderRadius: '50%', background: '#14B8A6', boxShadow: '0 0 6px #14B8A6' }} />
        <span style={{ fontSize: '12px', color: '#94A3B8' }}>API Connected</span>
      </div>
    </nav>
  )
}
