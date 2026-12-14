<template>
  <section class="request-evidence" aria-label="人工研判证据">
    <h4>人工研判证据</h4>
    <el-alert v-if="error" :title="error" type="warning" :closable="false" />
    <template v-else-if="evidence?.requests.length">
      <p v-if="evidence.snapshot_at" class="caption">
        展示 {{ evidence.requests.length }} / {{ evidence.referenced_requests }} 条已保存的请求引用及其当前回执。
      </p>
      <p v-else class="caption">该记录没有冻结摘要。以下是按请求 ID 能核对的触发请求回执。</p>
      <div class="request-table-wrap">
        <table aria-label="请求与源日志回执">
          <thead><tr><th scope="col">请求</th><th scope="col">入口 / 应用</th><th scope="col">Coraza / 业务证据</th></tr></thead>
          <tbody>
            <tr v-for="row in requests" :key="row.request_id"
              :class="{ 'anchor-request': row.request_id === evidence.anchor_request_id }">
              <td>
                <strong v-if="row.request_path" class="mono">{{ row.request_method }} {{ row.request_path }}</strong>
                <strong v-else>请求路径未留存</strong>
                <small>{{ time(timestamp(row)) }}<template v-if="row.request_id === evidence.anchor_request_id"> · 触发请求</template>
                  <template v-else-if="hasReference('baseline_peer_sessions', row.request_id)"> · 历史对照</template></small>
              </td>
              <td>
                <strong>{{ row.ingress ? row.ingress.status_code : '未采集' }} / {{ appStatuses(row) }}</strong>
                <small>{{ sessionLabel(row) }}<template v-if="row.application[0]?.route_group"> · {{ row.application[0].route_group }}</template></small>
                <small v-if="!row.request_path && row.application[0]?.resource_ref">资源引用 {{ row.application[0].resource_ref }}</small>
              </td>
              <td>
                {{ auditLabel(row.waf) }}
                <small v-for="decision in permissionDecisions(row)" :key="decision">应用权限 {{ decision }}</small>
                <small v-if="row.directory">发布目录 {{ row.directory.directory_version }} · {{ row.directory.link_count }} 条链接</small>
                <small v-else-if="hasReference('served_link_404_count', row.request_id)">命中本会话此前发布的目录链接</small>
                <small v-else-if="hasReference('unknown_link_404_count', row.request_id)">冻结时无关联目录发布证据</small>
                <el-button link type="primary" :aria-label="`${row.request_excerpt ? '查看 HTTP 报文' : '查看源回执'} ${row.request_id}`"
                  @click="$emit('request', row.request_id)">{{ row.request_excerpt ? '查看 HTTP 报文' : '查看源回执' }}</el-button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </template>
    <p v-else class="caption">当前没有可回查的请求证据。</p>
  </section>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import type { RequestEvidence, ReviewEvidence } from '@/api/webEvidence'

const props = defineProps<{ evidence: ReviewEvidence | null; error: string }>()
defineEmits<{ request: [id: string] }>()

function timestamp(row: RequestEvidence) {
  return row.application[0]?.handled_at ?? row.waf?.observed_at ?? row.ingress?.returned_at ?? row.directory?.served_at
}
const requests = computed(() => [...(props.evidence?.requests ?? [])].sort((a, b) =>
  (timestamp(a) ?? '9999').localeCompare(timestamp(b) ?? '9999'),
))
const clock = new Intl.DateTimeFormat('zh-CN', { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false })
function time(value: string | undefined) {
  if (!value) return '时间未采集'
  const instant = new Date(value)
  return `${clock.format(instant)}.${String(instant.getMilliseconds()).padStart(3, '0')}`
}
function hasReference(field: string, requestId: string) {
  return props.evidence?.fields?.[field]?.request_ids.includes(requestId)
}
function appStatuses(row: RequestEvidence) {
  return [...new Set(row.application.map(item => item.status_code))].join('、') || '未采集'
}
function sessionLabel(row: RequestEvidence) {
  if (!row.application.length) return '应用会话未知'
  if (row.application.every(item => item.trusted_session)) return '可信会话'
  if (row.application.every(item => !item.trusted_session)) return '未绑定可信会话'
  return '会话观测不一致'
}
const decisions: Record<string, string> = {
  allowed: '允许', denied: '拒绝', expired_share: '分享已过期', revoked_grant: '授权已撤销',
}
function permissionDecisions(row: RequestEvidence) {
  return [...new Set(row.application.flatMap(item => item.permission_decision
    ? [decisions[item.permission_decision] || item.permission_decision] : []))]
}
function auditLabel(waf: RequestEvidence['waf']) {
  if (!waf) return '尚未采集审计'
  if (waf.rule_ids.length) return `${waf.interrupted ? '已中断 · ' : ''}规则 ${waf.rule_ids.join('、')}`
  if (waf.interrupted) return '已中断 · 无规则 ID'
  return waf.complete ? '已确认无命中' : '审计不完整'
}
</script>

<style scoped>
.request-evidence { margin: 14px 0 20px; }
.request-evidence h4 { margin: 0 0 6px; }
.caption { margin: 0 0 8px; color: var(--muted); font-size: 13px; }
.request-table-wrap { overflow-x: auto; }
table { border-collapse: collapse; width: 100%; font-size: 13px; text-align: left; }
th, td { padding: 8px; border-bottom: 1px solid var(--border); vertical-align: top; }
th { white-space: nowrap; background: var(--content-bg); }
td strong { overflow-wrap: anywhere; }
small { display: block; margin-top: 3px; color: var(--muted); }
.anchor-request { background: var(--primary-soft); }
</style>
