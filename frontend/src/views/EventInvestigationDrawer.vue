<template>
  <el-drawer :model-value="!!eventId" title="事件调查" size="min(820px, 100%)" destroy-on-close @close="emit('close')">
    <div v-loading="busy" class="investigation">
      <el-alert v-if="error" :title="error" type="error" :closable="false" />
      <template v-if="report && event">
        <header class="incident-header">
          <div>
            <p>{{ sourceName(event.source) }} · {{ eventName(event.event_type) }} · {{ formatTime(event.event_time) }}</p>
            <h2>{{ title }}</h2>
          </div>
          <el-tag :type="disposition(event).tone">{{ disposition(event).text }}</el-tag>
        </header>

        <div class="facts">
          <div><span>来源</span><strong class="mono">{{ origin }}</strong></div>
          <div><span>目标</span><strong class="mono">{{ destination }}</strong></div>
          <div><span>严重度 / 协议</span><strong>{{ event.severity }} / {{ event.protocol || '未知' }}</strong></div>
          <div v-if="request?.ingress"><span>入口实际响应</span><strong>HTTP {{ request.ingress.status_code }}</strong></div>
        </div>

        <section class="investigation-card">
          <h3>处置方法与执行结果</h3>
          <p>{{ disposition(event).detail }}</p>
          <dl v-if="report.review_action || report.review_reason || report.review_assessment" class="facts-inline">
            <template v-if="report.review_action"><dt>最终决定</dt><dd>{{ decisionLabel(report.review_action) }}</dd></template>
            <template v-if="report.review_assessment"><dt>研判结论</dt><dd>{{ decisionLabel(report.review_assessment) }}</dd></template>
            <template v-if="report.review_reason"><dt>原因</dt><dd>{{ decisionLabel(report.review_reason) }}</dd></template>
            <template v-if="report.reviewed_at"><dt>结论时间</dt><dd>{{ formatTime(report.reviewed_at) }}</dd></template>
          </dl>
          <p v-if="control" class="control-verification">
            {{ control.first_limit.state === 'confirmed' ? '已核验入口与应用返回 HTTP 429' : '限速状态待核验或回执未齐' }}
            <template v-if="control.recovery.state === 'confirmed'"> · 已核验会话访问恢复</template>
          </p>
          <template v-if="policyEvidence">
            <p>{{ policyEvidence.policy.name }} · {{ decisionLabel(policyEvidence.policy.action) }} · {{ policyEvidence.policy.reason }}</p>
            <p v-if="policyEvidence.policy.expires_at">策略到期 {{ formatTime(policyEvidence.policy.expires_at) }}</p>
            <ul v-if="policyEvidence.audit.length">
              <li v-for="item in policyEvidence.audit" :key="item.enforcement_id">
                {{ item.executor }} · {{ item.target }} · {{ stateLabel(item.state) }}
                <template v-if="item.applied_at"> · {{ formatTime(item.applied_at) }}</template>
                <template v-if="item.error_message"> · {{ item.error_message }}</template>
              </li>
            </ul>
            <p v-else>尚无执行器回执。</p>
          </template>
          <p v-if="controlError" class="muted">{{ controlError }}</p>
          <div class="drill-links">
            <router-link v-if="report.web_review_id" class="panel-link" :to="{ name: 'analysis', query: { review: report.web_review_id } }">打开研判工作台</router-link>
            <router-link v-if="report.control_id" class="panel-link" :to="{ name: 'analysis', query: { view: 'controls', case: report.control_id } }">核对限速与恢复回执</router-link>
          </div>
        </section>

        <section v-if="ruleText || ruleIds.length || messages.length" class="investigation-card">
          <h3>检测规则</h3>
          <p v-if="ruleText">{{ ruleText }}</p>
          <div v-if="ruleIds.length" class="rule-list"><el-tag v-for="id in ruleIds" :key="id" effect="plain">规则 {{ id }}</el-tag></div>
          <ul v-if="messages.length"><li v-for="(message, index) in messages" :key="index">{{ message }}</li></ul>
        </section>

        <section class="investigation-card">
          <div class="evidence-heading"><h3>请求与流量证据</h3><span v-if="request?.request_id === report.request_id">触发请求</span></div>
          <div v-if="requestBusy" v-loading="true" class="evidence-loading" aria-label="正在读取请求证据" />
          <el-alert v-if="requestError" :title="requestError" type="warning" :closable="false" />
          <RequestEvidencePanel v-if="request" ref="requestPanel" :request="request" />
          <template v-else-if="!requestBusy && !requestError">
            <template v-if="nativeHttp">
              <h4>检测引擎记录的 HTTP 字段</h4><pre>{{ pretty(nativeHttp) }}</pre>
            </template>
            <p v-else class="muted">当前没有关联的 HTTP 报文。已留存的检测引擎记录可在下方查看。</p>
          </template>
          <ReviewRequestTable v-if="reviewEvidence || reviewError" :evidence="reviewEvidence" :error="reviewError" @request="openRequest" />
          <details v-if="nativeRecord || event.raw_ref" class="payload-section" @toggle="toggleRaw">
            <summary>查看原始检测引擎记录</summary>
            <pre v-if="rawLog || nativeRecord">{{ rawLog || pretty(nativeRecord) }}</pre>
            <p v-else class="muted">{{ rawState || '正在读取原始日志…' }}</p>
          </details>
        </section>

        <details class="investigation-card identifiers">
          <summary>关联标识</summary>
          <dl class="facts-inline">
            <dt>事件 ID</dt><dd class="mono">{{ event.event_id }}</dd>
            <template v-for="item in identifiers" :key="item.name">
              <template v-if="item.value"><dt>{{ item.name }}</dt><dd class="mono">{{ item.value }}</dd></template>
            </template>
          </dl>
        </details>
      </template>
    </div>
  </el-drawer>
</template>

<script setup lang="ts">
import { computed, nextTick, ref, watch } from 'vue'
import { getApiErrorMessage } from '@/api/client'
import { getEngineEvidence, getEventInvestigation } from '@/api/events'
import { getPolicyEvidence } from '@/api/policies'
import type { EventInvestigation } from '@/api/types'
import { getControlEvidence, getRequestEvidence, getReviewEvidence } from '@/api/webEvidence'
import type { ControlEvidence, RequestEvidence, ReviewEvidence } from '@/api/webEvidence'
import RequestEvidencePanel from './RequestEvidencePanel.vue'
import ReviewRequestTable from './ReviewRequestTable.vue'
import { attackLabel, decisionLabel, disposition, endpoint, eventName, formatTime, sourceName } from './eventPresentation'

const props = defineProps<{ eventId: string | null }>()
const emit = defineEmits<{ close: [] }>()
const report = ref<EventInvestigation | null>(null)
const request = ref<RequestEvidence | null>(null)
const requestPanel = ref<InstanceType<typeof RequestEvidencePanel> | null>(null)
const reviewEvidence = ref<ReviewEvidence | null>(null)
const control = ref<ControlEvidence | null>(null)
const policyEvidence = ref<Awaited<ReturnType<typeof getPolicyEvidence>> | null>(null)
const busy = ref(false)
const requestBusy = ref(false)
const error = ref('')
const requestError = ref('')
const reviewError = ref('')
const controlError = ref('')
const rawLog = ref('')
const rawState = ref('')
let eventRevision = 0
let requestRevision = 0

const event = computed(() => report.value?.event)
const nativeRecord = computed(() => event.value?.raw_data?.record ?? event.value?.raw_data?.evidence ?? null)
const normalized = computed(() => event.value?.normalized_data || {})
const audit = computed(() => request.value?.operator_http_audit)
const title = computed(() => {
  if (!event.value) return ''
  const label = attackLabel(event.value)
  return label === '—' ? eventName(event.value.event_type) : label
})
const origin = computed(() => endpoint(event.value?.src_ip || audit.value?.connection.client_ip || null,
  event.value?.src_port ?? audit.value?.connection.client_port ?? null))
const destination = computed(() => endpoint(event.value?.dst_ip || audit.value?.connection.host_ip || null,
  event.value?.dst_port ?? audit.value?.connection.host_port ?? null))
const ruleText = computed(() => typeof normalized.value.signature === 'string' ? normalized.value.signature : '')
const ruleIds = computed(() => {
  const ids: unknown = request.value?.waf?.rule_ids ?? normalized.value.rule_ids
  if (Array.isArray(ids)) return [...new Set(ids.map(String))]
  return normalized.value.signature_id ? [String(normalized.value.signature_id)] : []
})
const messages = computed(() => Array.isArray(normalized.value.messages)
  ? normalized.value.messages.flatMap(message => typeof message?.message === 'string' ? [message.message] : []) : [])
const nativeHttp = computed(() => {
  if (normalized.value.http && typeof normalized.value.http === 'object') return normalized.value.http
  if (typeof normalized.value.uri !== 'string') return null
  return { method: normalized.value.method, uri: normalized.value.uri, status: normalized.value.http_status,
    request_headers: normalized.value.request_headers, response_headers: normalized.value.response_headers }
})
const identifiers = computed(() => [
  { name: 'Coraza 事务', value: event.value?.coraza_transaction_id },
  { name: 'Suricata Flow ID', value: event.value?.suricata_flow_id },
  { name: 'Zeek UID', value: event.value?.zeek_uid },
  { name: '检测任务', value: event.value?.detection_task_id },
  { name: '动态策略', value: event.value?.policy_id },
])

const states: Record<string, string> = { pending: '待执行', applied: '已应用', failed: '失败', expired: '到期', revoked: '撤销' }
function stateLabel(state: string) { return states[state] || state }
function pretty(value: unknown) { return JSON.stringify(value, null, 2) }

async function openRequest(id: string, scroll = true) {
  const revision = ++requestRevision
  request.value = null
  requestError.value = ''
  requestBusy.value = true
  try {
    const evidence = await getRequestEvidence(id)
    if (revision !== requestRevision) return
    request.value = evidence
    if (scroll) {
      await nextTick()
      if (revision === requestRevision) requestPanel.value?.$el?.scrollIntoView({ block: 'nearest' })
    }
  } catch (cause) {
    if (revision === requestRevision) requestError.value = getApiErrorMessage(cause)
  } finally {
    if (revision === requestRevision) requestBusy.value = false
  }
}

async function toggleRaw(event: Event) {
  if (!(event.target as HTMLDetailsElement).open || nativeRecord.value || rawLog.value || rawState.value || !props.eventId) return
  const revision = eventRevision
  try {
    const data = await getEngineEvidence(props.eventId)
    if (revision !== eventRevision) return
    rawLog.value = data.content || ''
    rawState.value = rawLog.value ? '' : '原始日志文件或对应记录当前不可读取。'
  } catch (cause) {
    if (revision === eventRevision) rawState.value = getApiErrorMessage(cause)
  }
}

watch(() => props.eventId, async (id) => {
  const revision = ++eventRevision
  ++requestRevision
  report.value = request.value = reviewEvidence.value = control.value = policyEvidence.value = null
  error.value = requestError.value = reviewError.value = controlError.value = rawLog.value = rawState.value = ''
  requestBusy.value = false
  busy.value = Boolean(id)
  if (!id) return
  try {
    const detail = await getEventInvestigation(id)
    if (revision !== eventRevision) return
    report.value = detail
    if (detail.request_id) void openRequest(detail.request_id, false)
    if (detail.web_review_id) void getReviewEvidence(detail.web_review_id).then(value => {
      if (revision === eventRevision) reviewEvidence.value = value
    }).catch(cause => { if (revision === eventRevision) reviewError.value = getApiErrorMessage(cause) })
    if (detail.control_id) void getControlEvidence(detail.control_id).then(value => {
      if (revision === eventRevision) control.value = value
    }).catch(cause => { if (revision === eventRevision) controlError.value = getApiErrorMessage(cause) })
    if (detail.event.policy_id) void getPolicyEvidence(detail.event.policy_id).then(value => {
      if (revision === eventRevision) policyEvidence.value = value
    }).catch(cause => { if (revision === eventRevision) controlError.value = getApiErrorMessage(cause) })
  } catch (cause) {
    if (revision === eventRevision) error.value = getApiErrorMessage(cause)
  } finally {
    if (revision === eventRevision) busy.value = false
  }
}, { immediate: true })
</script>

<style scoped>
.investigation { display: grid; align-content: start; gap: 14px; min-height: 180px; }
.incident-header, .evidence-heading { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
.incident-header h2 { margin: 5px 0 2px; font-size: 24px; }
.incident-header p, .evidence-heading span, .muted { margin: 0; color: var(--muted); }
.facts { display: grid; grid-template-columns: repeat(auto-fit, minmax(145px, 1fr)); gap: 8px; }
.facts div { display: grid; gap: 4px; padding: 10px 12px; background: var(--content-bg); border-radius: 8px; }
.facts span { color: var(--muted); font-size: 12px; }
.facts strong { overflow-wrap: anywhere; }
.investigation-card { padding: 14px; border: 1px solid var(--border); border-radius: 10px; }
.investigation-card h3 { margin: 0 0 8px; font-size: 15px; }
.investigation-card p { margin: 5px 0; line-height: 1.55; }
.facts-inline { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 6px 13px; margin: 9px 0; }
.facts-inline dt { color: var(--muted); }
.facts-inline dd { margin: 0; overflow-wrap: anywhere; }
.rule-list, .drill-links { display: flex; flex-wrap: wrap; gap: 8px 14px; }
.drill-links { margin-top: 8px; }
.control-verification { color: var(--success); }
.investigation pre { max-height: 380px; overflow: auto; padding: 10px; background: var(--content-bg); border-radius: 6px; white-space: pre-wrap; overflow-wrap: anywhere; }
.evidence-loading { min-height: 70px; }
details summary { cursor: pointer; color: var(--primary); }
.payload-section { margin-top: 8px; }
</style>
