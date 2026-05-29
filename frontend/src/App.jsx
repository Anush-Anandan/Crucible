import { BrowserRouter, Routes, Route } from 'react-router-dom'
import Navbar        from './components/Navbar'
import Dashboard     from './pages/Dashboard'
import Upload        from './pages/Upload'
import Findings      from './pages/Findings'
import FindingDetail from './pages/FindingDetail'
import KillChain     from './pages/KillChain'

export default function App() {
  return (
    <BrowserRouter>
      <div style={{ minHeight: '100vh', background: '#0F172A' }}>
        <Navbar />
        <Routes>
          <Route path="/"             element={<Dashboard />} />
          <Route path="/upload"       element={<Upload />} />
          <Route path="/findings"     element={<Findings />} />
          <Route path="/findings/:id" element={<FindingDetail />} />
          <Route path="/killchain"    element={<KillChain />} />
        </Routes>
      </div>
    </BrowserRouter>
  )
}
