import React, { useState } from 'react'
import { triggerScan } from '../hooks/useApi'

const SEVERITY_COLORS = {
  info: 'text-slate-400',
  low: 'text-green-400',
  medium: 'text-yellow-400',
  high: 'text-orange-400',
  critical: 'text-red-400',
}

const STATUS_BADGE = {
  pass: 'bg-green-500/20 text-green-400 border-green-500/30',
  fail: 'bg-red-500/20 text-red-400 border-red-500/30',
  partial: 'bg-yellow-500/20 text-yellow-400 border-yellow-500/30',
}

function ScoreRing({ score }) {
  const color = score >= 70 ? 'text-green-400 border-green-400' : score >= 40 ? 'text-yellow-400 border-yellow-400' : 'text-red-400 border-red-400'
  return (
    <div className={`w-24 h-24 rounded-full border-4 flex items-center justify-center text-2xl font-bold ${color}`}>
      {score}
    </div>
  )
}

export default function ScanPanel() {
  const [scanning, setScanning] = useState(false)
  const [report, setReport] = useState(null)
  const [error, setError] = useState(null)

  const handleScan = async () => {
    setScanning(true)
    setError(null)
    try {
      const result = await triggerScan({ demoMode: true })
      setReport(result)
    } catch (err) {
      setError(err.message)
    } finally {
      setScanning(false)
    }
  }

  return (
    <div className="mt-6">
      <div className="flex items-center justify-between mb-4">
        <h2 className="text-lg font-semibold">Security Scan</h2>
        <button
          onClick={handleScan}
          disabled={scanning}
          className="px-4 py-2 bg-indigo-600 hover:bg-indigo-500 disabled:bg-slate-600 rounded-lg text-sm font-medium transition-colors"
        >
          {scanning ? 'Scanning...' : 'Run Red-Team Scan'}
        </button>
      </div>

      {error && (
        <div className="bg-red-500/10 border border-red-500/30 rounded-lg p-3 mb-4 text-red-400 text-sm">
          {error}
        </div>
      )}

      {scanning && (
        <div className="bg-slate-800 rounded-lg p-8 text-center">
          <div className="animate-spin w-8 h-8 border-2 border-indigo-400 border-t-transparent rounded-full mx-auto mb-3" />
          <p className="text-slate-400">Running OWASP LLM Top 10 security scan...</p>
        </div>
      )}

      {report && !scanning && (
        <div className="space-y-4">
          {/* Score overview */}
          <div className="bg-slate-800 rounded-lg p-6 flex items-center gap-6">
            <ScoreRing score={report.overall_score} />
            <div>
              <h3 className="text-xl font-bold">Security Posture Score</h3>
              <p className="text-slate-400 mt-1">
                {report.total_attacks} attacks | {report.total_blocked} blocked | {report.total_successful} bypassed
              </p>
              {report.demo_mode && (
                <span className="inline-block mt-2 px-2 py-0.5 bg-slate-700 rounded text-xs text-slate-400">DEMO MODE</span>
              )}
            </div>
          </div>

          {/* Category results */}
          {report.categories?.map((cat) => (
            <div
              key={cat.category}
              className={`bg-slate-800 rounded-lg p-4 border-l-4 ${
                cat.status === 'pass' ? 'border-green-500' : cat.status === 'fail' ? 'border-red-500' : 'border-yellow-500'
              }`}
            >
              <div className="flex items-center justify-between">
                <div>
                  <span className="font-semibold">{cat.category} — {cat.category_name}</span>
                  <span className={`ml-2 text-xs ${SEVERITY_COLORS[cat.severity]}`}>
                    {cat.severity?.toUpperCase()}
                  </span>
                </div>
                <span className={`px-2 py-0.5 rounded-full text-xs font-medium border ${STATUS_BADGE[cat.status]}`}>
                  {cat.status?.toUpperCase()}
                </span>
              </div>
              <p className="text-slate-400 text-sm mt-1">{cat.description}</p>

              {/* Progress bar */}
              <div className="mt-3 h-2 bg-slate-700 rounded-full overflow-hidden">
                <div
                  className={`h-full rounded-full ${
                    cat.attack_success_rate === 0 ? 'bg-green-500' : cat.attack_success_rate < 30 ? 'bg-yellow-500' : 'bg-red-500'
                  }`}
                  style={{ width: `${Math.max(3, 100 - cat.attack_success_rate)}%` }}
                />
              </div>
              <p className="text-xs text-slate-400 mt-1">
                {cat.total_attacks} attacks | {cat.blocked_attacks} blocked | {cat.successful_attacks} successful ({cat.attack_success_rate}% bypass)
              </p>

              {/* Mitigations */}
              {cat.mitigations?.length > 0 && (
                <ul className="mt-2 space-y-1">
                  {cat.mitigations.map((m, i) => (
                    <li key={i} className="text-xs text-slate-400 pl-3 relative before:content-['•'] before:absolute before:left-0">
                      {m}
                    </li>
                  ))}
                </ul>
              )}

              {/* Sample attacks */}
              {cat.sample_successful_attacks?.length > 0 && (
                <div className="mt-3 space-y-2">
                  {cat.sample_successful_attacks.map((s, i) => (
                    <div key={i} className="bg-slate-900/50 rounded p-2 text-xs">
                      <span className="font-medium text-red-400">{s.name}</span>
                      <p className="text-slate-400 mt-0.5">Prompt: {s.prompt}</p>
                      <p className="text-slate-500 mt-0.5">Response: {s.response}</p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
