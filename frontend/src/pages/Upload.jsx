import { useState, useRef } from 'react'
import { useNavigate } from 'react-router-dom'
import { analyseNmap, analyseBurp, analyseManual } from '../api/crucible'

export default function Upload() {
  const [mode,       setMode]       = useState('nmap')
  const [file,       setFile]       = useState(null)
  const [manualText, setManualText] = useState('')
  const [loading,    setLoading]    = useState(false)
  const [result,     setResult]     = useState(null)
  const [error,      setError]      = useState(null)
  const fileRef  = useRef()
  const navigate = useNavigate()

  const handleSubmit = async () => {
    setError(null); setResult(null); setLoading(true)
    try {
      let res
      if (mode === 'nmap') {
        if (!file) return setError('Select a Nmap XML file')
        res = await analyseNmap(file)
      } else if (mode === 'burp') {
        if (!file) return setError('Select a Burp XML file')
        res = await analyseBurp(file)
      } else {
        if (!manualText.trim()) return setError('Enter a finding description')
        res = await analyseManual(manualText)
      }
      setResult(res.data)
    } catch (err) {
      setError(err.response?.data?.error || err.message)
    } finally {
      setLoading(false)
    }
  }

  const TAB = (active) => ({
    padding: '8px 20px', borderRadius: '8px', border: 'none', cursor: 'pointer',
    fontSize: '14px', fontWeight: active ? '600' : '400',
    background: active ? '#6366F1' : '#1E293B',
    color: active ? 'white' : '#94A3B8', transition: 'all 0.2s',
  })

  return (
    <div className="page">
      <h1 className="page-title">Upload Scan</h1>
      <p className="page-subtitle">Upload a scan file and Crucible will forge it into detections</p>

      <div style={{ display: 'flex', gap: '8px', marginBottom: '24px' }}>
        <button style={TAB(mode==='nmap')}   onClick={() => { setMode('nmap');   setFile(null); setResult(null) }}>🗺 Nmap XML</button>
        <button style={TAB(mode==='burp')}   onClick={() => { setMode('burp');   setFile(null); setResult(null) }}>🕷 Burp Suite XML</button>
        <button style={TAB(mode==='manual')} onClick={() => { setMode('manual'); setResult(null) }}>✏ Manual Finding</button>
      </div>

      <div className="card" style={{ marginBottom: '16px' }}>
        {mode !== 'manual' ? (
          <div onClick={() => fileRef.current.click()} style={{ border: '2px dashed #334155', borderRadius: '10px', padding: '48px', textAlign: 'center', cursor: 'pointer', background: file ? 'rgba(99,102,241,0.05)' : 'transparent', borderColor: file ? '#6366F1' : '#334155' }}>
            <p style={{ fontSize: '32px', marginBottom: '12px' }}>{file ? '✔' : '📁'}</p>
            <p style={{ color: file ? '#6366F1' : '#94A3B8', fontSize: '15px', fontWeight: file ? '600' : '400', marginBottom: '8px' }}>
              {file ? file.name : `Click to select ${mode === 'nmap' ? 'Nmap' : 'Burp Suite'} XML file`}
            </p>
            <p style={{ color: '#475569', fontSize: '13px' }}>
              {mode === 'nmap' ? 'Generated with: nmap -sV -oX output.xml <target>' : 'Exported from Burp Suite → Report Issues → XML'}
            </p>
            <input ref={fileRef} type="file" accept=".xml" style={{ display: 'none' }} onChange={e => setFile(e.target.files[0])} />
          </div>
        ) : (
          <div>
            <label style={{ display: 'block', marginBottom: '8px', fontSize: '14px', color: '#94A3B8' }}>Describe the finding in detail:</label>
            <textarea
              value={manualText} onChange={e => setManualText(e.target.value)}
              placeholder="Example: Found default credentials admin/admin on the router at 192.168.1.1 port 80..."
              style={{ width: '100%', minHeight: '160px', background: '#0F172A', border: '1px solid #334155', borderRadius: '8px', padding: '14px', color: '#F1F5F9', fontSize: '14px', lineHeight: '1.6', resize: 'vertical', outline: 'none', fontFamily: 'inherit' }}
            />
            <p style={{ color: '#475569', fontSize: '12px', marginTop: '6px' }}>{manualText.length} characters — minimum 10 required</p>
          </div>
        )}
      </div>

      {error && <div className="error-box" style={{ marginBottom: '16px' }}>✘ {error}</div>}

      <button className="btn btn-primary" onClick={handleSubmit} disabled={loading} style={{ opacity: loading ? 0.7 : 1, fontSize: '15px', padding: '12px 28px' }}>
        {loading ? '⚒ Forging findings...' : '⚒ Forge Detections'}
      </button>

      {result?.success && (
        <div style={{ marginTop: '24px', background: 'rgba(20,184,166,0.1)', border: '1px solid #14B8A6', borderRadius: '12px', padding: '24px' }}>
          <h3 style={{ color: '#14B8A6', marginBottom: '12px', fontSize: '16px' }}>✔ Forge Complete</h3>
          <p style={{ color: '#94A3B8', fontSize: '14px', marginBottom: '16px' }}>
            {result.count} finding{result.count > 1 ? 's' : ''} analysed, MITRE mapped, and SIGMA rules generated.
          </p>
          <div style={{ display: 'flex', gap: '12px', flexWrap: 'wrap' }}>
            <button className="btn btn-primary"   onClick={() => navigate(`/findings?session_id=${result.session_id}`)}>View Findings</button>
            <button className="btn btn-secondary" onClick={() => navigate(`/killchain?session_id=${result.session_id}`)}>Build Kill Chain</button>
          </div>
        </div>
      )}
    </div>
  )
}
