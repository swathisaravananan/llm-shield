import React from 'react'

function StatCard({ label, value, color = 'text-white' }) {
  return (
    <div className="bg-slate-800 rounded-lg p-4 text-center">
      <div className={`text-2xl font-bold ${color}`}>{value}</div>
      <div className="text-slate-400 text-sm mt-1">{label}</div>
    </div>
  )
}

export default function StatsBar({ stats }) {
  if (!stats) {
    return (
      <div className="grid grid-cols-4 gap-4 mb-6">
        {[1, 2, 3, 4].map((i) => (
          <div key={i} className="bg-slate-800 rounded-lg p-4 h-20 animate-pulse" />
        ))}
      </div>
    )
  }

  const { total_requests, blocked_requests, threat_breakdown } = stats
  const highThreats = (threat_breakdown.high || 0) + (threat_breakdown.critical || 0)

  return (
    <div className="grid grid-cols-4 gap-4 mb-6">
      <StatCard label="Total Requests" value={total_requests} />
      <StatCard label="Blocked" value={blocked_requests} color="text-red-400" />
      <StatCard label="High/Critical Threats" value={highThreats} color="text-orange-400" />
      <StatCard
        label="Block Rate"
        value={total_requests > 0 ? `${Math.round((blocked_requests / total_requests) * 100)}%` : '0%'}
        color="text-green-400"
      />
    </div>
  )
}
