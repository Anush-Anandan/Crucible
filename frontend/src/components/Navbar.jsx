import { Link, useLocation } from 'react-router-dom'
import { useState, useEffect } from 'react'

const LINKS = [
  { to: '/',          label: 'Dashboard', icon: '◈' },
  { to: '/upload',    label: 'Upload',    icon: '⊕' },
  { to: '/findings',  label: 'Findings',  icon: '◉' },
  { to: '/killchain', label: 'Kill Chain',icon: '⛓' },
]

export default function Navbar() {
  const { pathname } = useLocation()
  const [scrolled, setScrolled] = useState(false)

  useEffect(() => {
    const fn = () => setScrolled(window.scrollY > 20)
    window.addEventListener('scroll', fn)
    return () => window.removeEventListener('scroll', fn)
  }, [])

  return (
    <nav style={{
      position:     'sticky',
      top:          0,
      zIndex:       200,
      height:       '64px',
      display:      'flex',
      alignItems:   'center',
      padding:      '0 28px',
      gap:          '40px',
      background:   scrolled
        ? 'rgba(6,9,16,0.92)' : 'rgba(6,9,16,0.7)',
      backdropFilter: 'blur(20px)',
      borderBottom: '1px solid rgba(99,102,241,0.12)',
      transition:   'background 0.3s',
    }}>

      {/* Logo */}
      <Link to="/" style={{ display: 'flex', alignItems: 'center', gap: '12px', flexShrink: 0 }}>
        <div style={{
          width: '36px', height: '36px',
          background: 'linear-gradient(135deg, #6366F1, #818CF8)',
          borderRadius: '10px',
          display: 'flex', alignItems: 'center', justifyContent: 'center',
          fontSize: '18px',
          boxShadow: '0 0 16px rgba(99,102,241,0.4)',
        }}>
          ⚒
        </div>
        <div>
          <div style={{
            fontFamily: 'Syne, sans-serif',
            fontWeight: '800',
            fontSize: '18px',
            letterSpacing: '-0.04em',
            background: 'linear-gradient(90deg, #F1F5F9 0%, #818CF8 100%)',
            WebkitBackgroundClip: 'text',
            WebkitTextFillColor: 'transparent',
            lineHeight: '1.1',
          }}>
            Crucible
          </div>
          <div style={{
            fontFamily: 'JetBrains Mono, monospace',
            fontSize: '9px',
            color: '#2DD4BF',
            letterSpacing: '0.08em',
            lineHeight: '1',
          }}>
            FORGE · DETECT · DEFEND
          </div>
        </div>
      </Link>

      {/* Nav links */}
      <div style={{ display: 'flex', gap: '4px', flex: 1 }}>
        {LINKS.map(link => {
          const active = pathname === link.to
          return (
            <Link key={link.to} to={link.to} style={{
              display:      'flex',
              alignItems:   'center',
              gap:          '7px',
              padding:      '7px 14px',
              borderRadius: '8px',
              fontFamily:   'Instrument Sans, sans-serif',
              fontSize:     '14px',
              fontWeight:   active ? '600' : '400',
              color:        active ? '#818CF8' : '#64748B',
              background:   active ? 'rgba(99,102,241,0.12)' : 'transparent',
              border:       active ? '1px solid rgba(99,102,241,0.2)' : '1px solid transparent',
              transition:   'all 0.15s',
              textDecoration: 'none',
            }}
            onMouseEnter={e => { if (!active) { e.currentTarget.style.color='#94A3B8'; e.currentTarget.style.background='rgba(255,255,255,0.04)' } }}
            onMouseLeave={e => { if (!active) { e.currentTarget.style.color='#64748B'; e.currentTarget.style.background='transparent' } }}
            >
              <span style={{ fontSize: '13px', opacity: active ? 1 : 0.6 }}>{link.icon}</span>
              {link.label}
            </Link>
          )
        })}
      </div>

      {/* Right side status */}
      <div style={{ display: 'flex', alignItems: 'center', gap: '16px', marginLeft: 'auto' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '7px' }}>
          <div style={{
            width: '7px', height: '7px',
            borderRadius: '50%',
            background: '#34D399',
            boxShadow: '0 0 8px #34D399',
            animation: 'glow-pulse 2s infinite',
          }} />
          <span style={{ fontFamily:'JetBrains Mono,monospace', fontSize:'11px', color:'#475569' }}>
            API LIVE
          </span>
        </div>
        <div style={{
          fontFamily: 'JetBrains Mono, monospace',
          fontSize: '10px',
          color: '#334155',
          background: 'rgba(255,255,255,0.04)',
          border: '1px solid rgba(255,255,255,0.06)',
          padding: '4px 10px',
          borderRadius: '6px',
        }}>
          v1.0.0
        </div>
      </div>
    </nav>
  )
}
