<template>
  <div class="request-evidence">
  <section class="http-message" aria-label="源日志中的 HTTP 报文">
    <template v-if="request.operator_http_audit">
      <h4>原始 HTTP 请求 · Coraza 审计</h4>
      <pre>{{ httpRequest }}</pre>
      <p v-if="request.operator_http_audit.connection.client_ip" class="muted">
        审计记录的客户端 {{ request.operator_http_audit.connection.client_ip }}<template
          v-if="request.operator_http_audit.connection.client_port"> 端口 {{ request.operator_http_audit.connection.client_port }}</template>
      </p>
      <details class="audit-json">
        <summary>查看请求在 Coraza 中保存的字段</summary>
        <pre>{{ JSON.stringify(request.operator_http_audit.request, null, 2) }}</pre>
      </details>
      <template v-if="request.operator_http_audit.response">
        <h4>原始 HTTP 响应 · Coraza 审计</h4>
        <pre>{{ JSON.stringify(request.operator_http_audit.response, null, 2) }}</pre>
      </template>
      <p v-else class="muted">这笔 Coraza 审计未留存 HTTP 响应记录。</p>
    </template>
    <template v-else-if="request.request_excerpt">
      <h4>HTTP 请求片段 · Coraza 审计</h4>
      <pre>{{ httpRequest }}</pre>
      <p class="muted">仅展示审计中留存的请求行字段与允许展示的请求头。<template v-if="request.request_excerpt.query_omitted">查询参数已省略。</template></p>
      <p v-if="request.request_excerpt.body_bytes === 0" class="muted">审计记录的请求体长度为 0 字节。</p>
      <p v-else-if="request.request_excerpt.body_bytes !== null" class="muted">审计记录的请求体长度为 {{ request.request_excerpt.body_bytes }} 字节，正文未展示。</p>
      <p v-else class="muted">未记录请求体长度。</p>
    </template>
    <p v-else-if="request.request_path" class="mono evidence-id">{{ request.request_method }} {{ request.request_path }} · 仅留存方法和路径</p>
    <p v-else class="muted">没有留存可展示的 HTTP 请求片段。</p>
    <p v-if="request.operator_audit_status === 'unavailable'" class="muted">当前留存的审计文件中未查到这笔原始记录。</p>
    <h4>HTTP 响应 · Caddy 入口日志</h4>
    <p v-if="request.ingress">状态码 {{ request.ingress.status_code }}<template v-if="request.ingress.response_bytes !== null">
      · 响应体大小 {{ request.ingress.response_bytes }} 字节</template></p>
    <p v-else>尚无入口响应日志。</p>
    <p class="muted">这一证据源未保存响应头和响应正文。</p>
  </section>
  <p class="mono evidence-id">{{ request.request_id }}</p>
  <dl>
    <dt>Caddy 入口回执</dt>
    <dd v-if="request.ingress">HTTP {{ request.ingress.status_code }} · {{ date(request.ingress.returned_at) }}</dd>
    <dd v-else>尚无入口回执</dd>
    <dt>应用观测</dt>
    <dd v-for="(item, index) in request.application" :key="index">
      HTTP {{ item.status_code }} · {{ item.trusted_session ? '可信会话' : '无可信会话' }}
      · {{ item.route_group || '路由组未知' }} · {{ date(item.handled_at) }}
      <template v-if="item.permission_decision"> · {{ permissions[item.permission_decision] || item.permission_decision }}</template>
    </dd>
    <dd v-if="!request.application.length">尚无关联应用观测</dd>
    <dt>Coraza 规则命中</dt>
    <dd>{{ request.waf ? request.waf.rule_ids.length ? request.waf.rule_ids.join('、') :
      request.waf.complete ? '已确认无命中' : '审计不完整' : '尚无审计证据' }}</dd>
    <dd v-if="request.waf">原生事务 {{ request.waf.coraza_transaction_id }}
      · {{ date(request.waf.observed_at) }}<template v-if="request.waf.interrupted"> · 已中断</template>
    </dd>
    <dd v-if="request.operator_http_audit?.rule_messages?.length" class="http-message">
      <details class="audit-json">
        <summary>查看原始命中信息与匹配位置</summary>
        <pre>{{ request.operator_http_audit.rule_messages.join('\n\n') }}</pre>
      </details>
    </dd>
    <template v-if="request.directory">
      <dt>目录发布</dt>
      <dd>{{ request.directory.directory_version }} · {{ request.directory.link_count }} 条链接
        · {{ date(request.directory.served_at) }}</dd>
    </template>
  </dl>
  </div>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import type { RequestEvidence } from '@/api/webEvidence'
import { formatTime as date } from './eventPresentation'

const props = defineProps<{ request: RequestEvidence }>()
const permissions: Record<string, string> = {
  allowed: '允许', denied: '拒绝', expired_share: '分享过期', revoked_grant: '授权撤销',
}
const httpRequest = computed(() => {
  const row = props.request
  const original = row?.operator_http_audit?.request
  if (original) {
    const start = [original.method, original.uri, original.protocol || original.http_version].filter(Boolean).join(' ')
    const headers = Object.entries(original.headers ?? {}).flatMap(([name, values]) =>
      Array.isArray(values) ? values.map(value => `${name}: ${value}`) : [`${name}: ${values}`],
    )
    const body = original.body
    return [start, ...headers, ...(body ? ['', typeof body === 'string' ? body : JSON.stringify(body, null, 2)] : [])].join('\n')
  }
  if (!row?.request_excerpt) return ''
  const { protocol, headers } = row.request_excerpt
  return [[row.request_method, row.request_path, protocol].filter(Boolean).join(' '),
    ...Object.entries(headers).flatMap(([name, values]) => values.map(value => `${name}: ${value}`)),
  ].join('\n')
})
</script>

<style scoped>
.http-message { margin-bottom: 14px; }
.http-message h4 { margin: 12px 0 6px; }
.http-message p { margin: 4px 0; }
.audit-json summary { margin: 6px 0; cursor: pointer; color: var(--primary); }
.http-message pre { padding: 10px 12px; margin: 6px 0; overflow-x: auto; border: 1px solid var(--border);
  border-radius: 6px; background: var(--panel-bg); white-space: pre-wrap; overflow-wrap: anywhere; }
dt { margin-top: 10px; font-weight: 600; }
dd { margin: 4px 0 0; }
.muted { color: var(--muted); }
.evidence-id { overflow-wrap: anywhere; font-size: 12px; color: var(--muted); }
</style>
