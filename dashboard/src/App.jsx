import React from 'react'
import StatsBar from './components/StatsBar'
import TrafficTable from './components/TrafficTable'
import ScanPanel from './components/ScanPanel'
import { useTraffic, useStats } from './hooks/useApi'

export default function App() {
  const { traffic, loading } = useTraffic()
  const stats = useStats()

  return (
    <div className="min-h-screen bg-slate-900 text-slate-200">
      {/* Header */}
      <header className="border-b border-slate-700 bg-slate-800/50 backdrop-blur">
        <div className="max-w-7xl mx-auto px-4 py-4 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="w-8 h-8 bg-indigo-600 rounded-lg flex items-center justify-center text-sm font-bold">
              S
            </div>
            <div>
              <h1 className="text-lg font-bold">LLM Shield</h1>
              <p className="text-xs text-slate-400">AI Firewall Security Testing Framework</p>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <span className="w-2 h-2 bg-green-400 rounded-full animate-pulse" />
            <span className="text-sm text-slate-400">Proxy Active</span>
          </div>
        </div>
      </header>

      {/* Main content */}
      <main className="max-w-7xl mx-auto px-4 py-6">
        <StatsBar stats={stats} />
        <TrafficTable traffic={traffic} loading={loading} />
        <ScanPanel />
      </main>

      {/* Footer */}
      <footer className="border-t border-slate-700 mt-8">
        <div className="max-w-7xl mx-auto px-4 py-4 text-center text-slate-500 text-sm">
          LLM Shield v1.0.0 — OWASP Top 10 for LLM Applications 2025
        </div>
      </footer>
    </div>
  )
}
