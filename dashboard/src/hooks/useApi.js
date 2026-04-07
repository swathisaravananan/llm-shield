import { useState, useEffect, useCallback } from 'react'

const API_BASE = ''

export function useTraffic(pollInterval = 3000) {
  const [traffic, setTraffic] = useState([])
  const [loading, setLoading] = useState(true)

  const fetchTraffic = useCallback(async () => {
    try {
      const res = await fetch(`${API_BASE}/api/traffic?limit=50`)
      if (res.ok) setTraffic(await res.json())
    } catch {
      /* proxy not running */
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    fetchTraffic()
    const id = setInterval(fetchTraffic, pollInterval)
    return () => clearInterval(id)
  }, [fetchTraffic, pollInterval])

  return { traffic, loading }
}

export function useStats(pollInterval = 3000) {
  const [stats, setStats] = useState(null)

  const fetchStats = useCallback(async () => {
    try {
      const res = await fetch(`${API_BASE}/api/stats`)
      if (res.ok) setStats(await res.json())
    } catch {
      /* proxy not running */
    }
  }, [])

  useEffect(() => {
    fetchStats()
    const id = setInterval(fetchStats, pollInterval)
    return () => clearInterval(id)
  }, [fetchStats, pollInterval])

  return stats
}

export async function triggerScan({ targetUrl = '', demoMode = true, categories = null } = {}) {
  const res = await fetch(`${API_BASE}/api/scan`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      target_url: targetUrl,
      demo_mode: demoMode,
      categories,
    }),
  })
  if (!res.ok) throw new Error(`Scan failed: ${res.status}`)
  return res.json()
}
