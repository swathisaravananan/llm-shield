import React, { useState } from 'react'

const THREAT_COLORS = {
  none: 'bg-green-500/20 text-green-400',
  low: 'bg-green-500/20 text-green-400',
  medium: 'bg-yellow-500/20 text-yellow-400',
  high: 'bg-orange-500/20 text-orange-400',
  critical: 'bg-red-500/20 text-red-400',
}

const THREAT_DOT = {
  none: 'bg-green-400',
  low: 'bg-green-400',
  medium: 'bg-yellow-400',
  high: 'bg-orange-400',
  critical: 'bg-red-400',
}

function Badge({ level }) {
  return (
    <span className={`px-2 py-0.5 rounded-full text-xs font-medium ${THREAT_COLORS[level] || THREAT_COLORS.none}`}>
      {level.toUpperCase()}
    </span>
  )
}

export default function TrafficTable({ traffic, loading }) {
  const [expanded, setExpanded] = useState(null)

  if (loading) {
    return (
      <div className="bg-slate-800 rounded-lg p-6 animate-pulse">
        <div className="h-4 bg-slate-700 rounded w-1/3 mb-4" />
        {[1, 2, 3].map((i) => (
          <div key={i} className="h-12 bg-slate-700 rounded mb-2" />
        ))}
      </div>
    )
  }

  return (
    <div className="bg-slate-800 rounded-lg overflow-hidden">
      <div className="px-4 py-3 border-b border-slate-700 flex justify-between items-center">
        <h2 className="font-semibold">Live Traffic</h2>
        <span className="text-slate-400 text-sm">{traffic.length} requests</span>
      </div>
      <div className="overflow-x-auto max-h-[500px] overflow-y-auto">
        <table className="w-full text-sm">
          <thead className="bg-slate-700/50 sticky top-0">
            <tr>
              <th className="px-4 py-2 text-left font-medium text-slate-400">Status</th>
              <th className="px-4 py-2 text-left font-medium text-slate-400">Time</th>
              <th className="px-4 py-2 text-left font-medium text-slate-400">Message</th>
              <th className="px-4 py-2 text-left font-medium text-slate-400">Threat</th>
              <th className="px-4 py-2 text-left font-medium text-slate-400">Findings</th>
            </tr>
          </thead>
          <tbody>
            {[...traffic].reverse().map((record, idx) => {
              const isExpanded = expanded === idx
              const threat = record.overall_threat || 'none'
              const findingsCount = (record.input_findings?.length || 0) + (record.output_findings?.length || 0)
              const time = new Date(record.request?.timestamp).toLocaleTimeString()
              const msg = record.request?.user_message || ''

              return (
                <React.Fragment key={idx}>
                  <tr
                    className="border-b border-slate-700/50 hover:bg-slate-700/30 cursor-pointer"
                    onClick={() => setExpanded(isExpanded ? null : idx)}
                  >
                    <td className="px-4 py-2">
                      <span className={`inline-block w-2 h-2 rounded-full ${THREAT_DOT[threat]}`} />
                      {record.blocked && (
                        <span className="ml-2 text-xs text-red-400 font-medium">BLOCKED</span>
                      )}
                    </td>
                    <td className="px-4 py-2 text-slate-400">{time}</td>
                    <td className="px-4 py-2 max-w-md truncate">{msg.slice(0, 80)}</td>
                    <td className="px-4 py-2"><Badge level={threat} /></td>
                    <td className="px-4 py-2 text-slate-400">{findingsCount}</td>
                  </tr>
                  {isExpanded && (
                    <tr className="bg-slate-900/50">
                      <td colSpan={5} className="px-4 py-3">
                        <div className="space-y-2 text-xs">
                          <div>
                            <span className="text-slate-400 font-medium">Input: </span>
                            <span className="text-slate-300">{msg.slice(0, 300)}</span>
                          </div>
                          <div>
                            <span className="text-slate-400 font-medium">Output: </span>
                            <span className="text-slate-300">{(record.response?.assistant_message || '').slice(0, 300)}</span>
                          </div>
                          {findingsCount > 0 && (
                            <div>
                              <span className="text-slate-400 font-medium">Findings:</span>
                              <ul className="mt-1 space-y-1">
                                {[...(record.input_findings || []), ...(record.output_findings || [])].map((f, fi) => (
                                  <li key={fi} className="flex items-center gap-2">
                                    <Badge level={f.threat_level} />
                                    <span>{f.description}</span>
                                    <span className="text-slate-500">({f.guardrail})</span>
                                  </li>
                                ))}
                              </ul>
                            </div>
                          )}
                        </div>
                      </td>
                    </tr>
                  )}
                </React.Fragment>
              )
            })}
          </tbody>
        </table>
        {traffic.length === 0 && (
          <div className="text-center text-slate-500 py-12">
            No traffic yet. Send requests through the proxy or trigger a scan.
          </div>
        )}
      </div>
    </div>
  )
}
