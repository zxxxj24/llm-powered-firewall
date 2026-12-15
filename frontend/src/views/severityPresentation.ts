export const severityLevels = Array.from({ length: 11 }, (_, level) => level)

// Sequential scale: low severities stay cool, high severities move to red.
const severityColors: Record<number, string> = {
  0: '#cbd5e1',
  1: '#94a3b8',
  2: '#7dd3fc',
  3: '#38bdf8',
  4: '#2dd4bf',
  5: '#a3e635',
  6: '#facc15',
  7: '#fb923c',
  8: '#f87171',
  9: '#ef4444',
  10: '#b91c1c',
}

export function severityColor(level: number) {
  return severityColors[level] ?? severityColors[0]
}
