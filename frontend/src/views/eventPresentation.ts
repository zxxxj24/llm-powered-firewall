import type { SecurityEvent } from '@/api/types'

export const attackTypes: Record<string, string> = {
  sql_injection: 'SQL 注入', xss: '跨站脚本（XSS）', command_injection: '命令注入',
  path_traversal: '路径遍历', port_scan: '端口扫描', info_probe: '扫描器探测',
  network_signature: '网络特征告警', waf_rule_match: '其他 Web 规则命中', _unclassified: '未分类攻击',
}

export const eventTypes: Record<string, string> = {
  waf_rejection: '入口拒绝', ids_alert: '入侵检测告警', behavior_anomaly: '会话行为告警',
  http_request: 'HTTP 事务', stale_directory_links: '目录坏链',
  network_connection: '网络连接', network_flow: '网络流量', dns_query: 'DNS 查询',
  tls_session: 'TLS 会话', conn: '连接日志', dns: 'DNS 观测', ssl: 'TLS 观测',
  tls: 'TLS 观测', flow: '流量记录',
}

const signals: Record<string, string> = {
  repeated_permission_denial: '重复权限拒绝', repeated_not_found: '重复访问不存在的资源',
  unattributed_not_found: '未归属会话的资源缺失', route_deviation: '路由访问偏离基线',
}

type Tone = 'success' | 'warning' | 'danger' | 'info' | 'primary'
const dispositions: Record<string, { text: string; tone: Tone; detail: string }> = {
  waf_rejected: { text: '已拒绝', tone: 'success', detail: 'Coraza 审计记录事务已中断。入口状态以 Caddy 回执为准。' },
  ips_drop_reported: { text: '引擎报告丢包', tone: 'success', detail: 'Suricata 原生告警报告了丢包。此事件没有独立的目标侧回执。' },
  control_approved: { text: '限速待加载', tone: 'warning', detail: '会话限速已批准，等待执行器加载。' },
  control_active: { text: '限速已加载', tone: 'success', detail: '执行器已加载会话限速。点击处置核验查看入口与应用的 429 回执。' },
  control_expired: { text: '限速已到期', tone: 'info', detail: '会话限速已到期，可以核对历史限速和恢复样本。' },
  control_revoked: { text: '限速已撤销', tone: 'info', detail: '会话限速已撤销，可以核对历史限速和恢复样本。' },
  policy_proposed: { text: '策略已提出', tone: 'warning', detail: '动态策略已提出，等待校验和批准。' },
  policy_pending: { text: '策略待校验', tone: 'warning', detail: '动态策略正在等待校验。' },
  policy_validated: { text: '策略待批准', tone: 'warning', detail: '动态策略校验已完成，等待批准。' },
  policy_approved: { text: '策略待执行', tone: 'warning', detail: '动态策略已批准，等待执行器回执。' },
  policy_active: { text: '策略已下发', tone: 'success', detail: '可查执行器记录。数据面效果需要独立流量回执。' },
  policy_expired: { text: '策略已到期', tone: 'info', detail: '这条动态策略已到期。' },
  policy_revoked: { text: '策略已撤销', tone: 'info', detail: '这条动态策略已撤销。' },
  policy_revoke_requested: { text: '策略撤销中', tone: 'warning', detail: '撤销请求已登记，等待执行器处理。' },
  policy_failed: { text: '策略失败', tone: 'danger', detail: '策略处理失败，详见策略执行记录。' },
  review_pending: { text: '待研判', tone: 'warning', detail: '后台研判排队或处理中，当前请求遵循现有转发策略。' },
  review_failed: { text: '研判失败', tone: 'danger', detail: '本事件的研判失败，可查看记录中的原因。' },
  monitoring: { text: '持续观察', tone: 'info', detail: '继续观察这条告警，当前没有关联的动态控制。' },
  reviewed_without_control: { text: '已研判 · 未执行', tone: 'info', detail: '研判已完成，当前没有关联的处置执行记录。' },
  not_enforced: { text: '仅告警', tone: 'warning', detail: '系统记录了告警，当前没有关联的拦截或限速回执。' },
  recorded: { text: '仅记录', tone: 'info', detail: '这是流量观测记录。' },
  offline_result: { text: '离线检测', tone: 'info', detail: '这是检测任务的结果，报告内容归属该次任务。' },
}

const decisions: Record<string, string> = {
  monitor: '持续观察', allow: '按现有策略转发', rate_limit: '会话限速', challenge: '验证挑战',
  block: '阻断', alert: '告警', reject: '拒绝',
  suspicious: '可疑', explained: '已有业务解释', inconclusive: '证据未定',
  malicious: '有害', benign: '正常', unknown: '未知',
  stale_directory_links: '目录坏链已归因', insufficient_evidence: '证据不足',
  untrusted_session: '缺少可信会话', shadow_mode: '影子模式，仅记录建议',
  model_timeout: '模型调用超时', deadline_exceeded: '超过研判时限',
  missing_independent_evidence: '缺少独立处置证据',
}

export function attackName(type: string) { return attackTypes[type] || type }

export function attackLabel(row: SecurityEvent) {
  if (row.attack_type) return attackName(row.attack_type)
  const signal = row.normalized_data?.signal
  if (typeof signal === 'string' && signals[signal]) return signals[signal]
  if (row.label === 'attack') return '未分类攻击'
  return row.event_type === 'behavior_anomaly' ? '行为异常待核' : '—'
}

export function eventName(type: string) { return eventTypes[type] || type }
const sources: Record<string, string> = { coraza: 'Coraza', suricata: 'Suricata', zeek: 'Zeek', web_service: '应用观测' }
export function sourceName(source: string) { return sources[source] || source }
export function decisionLabel(code: string) { return decisions[code] || code }
export function disposition(row: SecurityEvent) { return dispositions[row.disposition || ''] || dispositions.recorded }
export function severityClass(level: number) {
  if (level >= 8) return 'sev-critical'
  if (level >= 6) return 'sev-high'
  if (level >= 3) return 'sev-medium'
  return 'sev-low'
}
export function endpoint(ip: string | null, port: number | null) {
  if (!ip) return '—'
  if (port === null) return ip
  return ip.includes(':') ? `[${ip}]:${port}` : `${ip}:${port}`
}
export function formatTime(value: string | null) {
  if (!value) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  const pad = (part: number) => String(part).padStart(2, '0')
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} `
    + `${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`
}
