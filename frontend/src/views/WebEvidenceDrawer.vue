<template>
  <el-drawer :model-value="!!selection" :title="control ? '处置核验' : '处置证据'"
    size="min(720px, 100%)" @close="$emit('close')">
    <section v-loading="busy" class="evidence-drawer">
      <el-alert v-if="error" :title="error" type="error" :closable="false" />
      <div v-if="review">
        <h3>策略校验</h3>
        <p>研判建议 {{ label(review.recommendation) }} · 最终动作 {{ label(review.decision_action) }}</p>
        <p v-if="review.validation_result">{{ label(review.validation_result) }}</p>
        <el-button v-if="review.control_id" link type="primary" @click="$emit('control', review.control_id)">打开对应控制</el-button>
        <h3>摘要来源</h3>
        <p v-if="review.snapshot_at">冻结时间 {{ date(review.snapshot_at) }}</p>
        <p v-if="review.summary_hash" class="mono evidence-id">{{ review.summary_hash }}</p>
        <p v-if="review.fields" class="muted">展开字段可查看冻结时保存的样本请求。点开请求后显示目前已采集的证据。</p>
        <details v-for="(entry, field) in review.fields" :key="field" class="evidence-item">
          <summary>{{ fieldLabels[field] || field }} · {{ formatValue(review.values[field]) }}</summary>
          <p>{{ label(entry.source) }}</p>
          <el-button v-for="id in entry.request_ids" :key="id" link type="primary"
            :title="id" @click="loadRequest(id)">{{ id }}</el-button>
          <p v-if="!entry.request_ids.length" class="muted">该字段在冻结时没有匹配的样本。</p>
        </details>
        <p v-if="!review.fields">此研判未保存字段引用。</p>
        <el-button v-if="review.anchor_request_id" link type="primary" @click="loadRequest(review.anchor_request_id)">
          查看触发请求与规则命中
        </el-button>
      </div>
      <div v-if="control" :key="control.control_id">
        <div class="case-header">
          <h2>{{ controlHeadline }}</h2>
          <p>{{ control.service_id }} · {{ label(control.state) }} · {{ day(control.approved_at) }}</p>
        </div>
        <section v-if="control.behavior" class="case-assessment" aria-labelledby="case-assessment-heading">
          <h3 id="case-assessment-heading">威胁研判 · {{ behaviorHeadline }}</h3>
          <p>{{ behaviorSummary }}</p>
          <dl v-if="control.behavior.request_count" class="behavior-facts">
            <div>
              <dt>请求行为</dt>
              <dd>{{ statusSummary }}<template v-if="routeSummary"> · {{ routeSummary }}</template></dd>
            </div>
            <div>
              <dt>应用证据</dt>
              <dd>{{ control.behavior.distinct_missing_resources }} 个有标识的缺失资源 ·
                {{ control.behavior.permission_checks ? `${control.behavior.permission_denials} 次权限拒绝 / ${control.behavior.permission_checks} 次记录` : '无权限判定记录' }}</dd>
            </div>
            <div>
              <dt>Coraza</dt>
              <dd>完整审计 {{ control.behavior.waf_complete }}/{{ control.behavior.request_count }}
                · 已记录命中 {{ control.behavior.waf_matches }} 次<template v-if="control.behavior.waf_interruptions"> · 中断 {{ control.behavior.waf_interruptions }} 次</template></dd>
            </div>
            <div>
              <dt>同路由对照</dt>
              <dd>{{ peerSummary }}。此案例未记录可用的历史正常基线。</dd>
            </div>
          </dl>
        </section>
        <section class="case-reason" aria-labelledby="case-reason-heading">
          <h3 id="case-reason-heading">限速依据与范围</h3>
          <p>{{ controlReason }}</p>
          <el-button v-if="control.approval_samples.length" link type="primary"
            @click="showApprovalEvidence">核对 {{ control.approval_samples.length }} 条规则计数记录</el-button>
        </section>
        <ol class="case-outcomes" aria-label="处置结果">
          <li v-for="step in outcomeSteps" :key="step.name" class="case-outcome" :data-state="step.evidence.state">
            <div class="case-outcome-heading">
              <h3>{{ step.title }}</h3>
              <el-button v-if="step.evidence.request_id" link type="primary"
                :aria-label="`核对回执：${step.name}`" @click="loadRequest(step.evidence.request_id, step.name, step.description)">
                核对回执
              </el-button>
            </div>
            <p>{{ step.description }}</p>
            <p v-if="step.evidence.request_id" class="case-outcome-meta">
              <time v-if="step.evidence.observed_at" :datetime="step.evidence.observed_at">
                {{ time(step.evidence.observed_at) }}
              </time>
              <span>入口 {{ step.evidence.ingress_status ?? '待核验' }} · 应用 {{ step.evidence.application_status ?? '待核验' }}</span>
            </p>
          </li>
        </ol>
        <section v-if="control.approval" ref="approvalSection" tabindex="-1" class="approval-section"
          aria-labelledby="approval-evidence-heading">
          <h3 id="approval-evidence-heading">{{ fixedApproval ? '固定规则使用的请求证据' : '策略重算使用的 404 样本' }}</h3>
          <p v-if="fixedApproval">时间窗 {{ preciseTime(control.approval.window_start) }} 至 {{ preciseTime(control.approved_at) }}。
            应用侧按会话统计不同请求的 2xx，入口回执和 Coraza 审计用于核对同一请求。</p>
          <p v-else>策略共重算出 {{ control.evidence_count }} 条 404 观测。这里列出授权时保存的请求引用及目前能核对的回执。</p>
          <p v-if="control.approval_samples.length" class="approval-summary">
            已找到 {{ resolvedApprovalCount }}/{{ control.approval_samples.length }} 条符合授权条件的应用观测，
            {{ matchedApprovalCount }} 条入口与应用状态一致。
          </p>
          <p v-else>此控制未保存逐条请求引用。</p>
          <div v-if="control.approval_samples.length" class="approval-table-wrap">
            <table class="approval-table" aria-labelledby="approval-evidence-heading">
              <thead><tr><th scope="col">应用时间 / 路由组</th><th scope="col">应用 / 入口</th>
                <th scope="col">Coraza 审计</th><th scope="col">证据作用</th></tr></thead>
              <tbody>
                <tr v-for="(sample, index) in control.approval_samples" :key="sample.request_id"
                  :class="{ 'approval-anchor': sample.is_anchor }">
                  <td>
                    <time v-if="sample.application" :datetime="sample.application.handled_at">
                      {{ preciseTime(sample.application.handled_at) }}
                    </time>
                    <span v-else>待核对</span>
                    <small v-if="sample.application">{{ sample.application.route_group || '路由组未知' }} · 会话 A</small>
                  </td>
                  <td>
                    {{ sample.application?.status_code ?? '—' }} / {{ sample.ingress?.status_code ?? '—' }}
                    <small v-if="!sample.application">未找到匹配的应用观测</small>
                    <small v-else-if="!sample.ingress">缺入口回执</small>
                    <small v-else-if="sample.application.status_code !== sample.ingress.status_code">状态不一致</small>
                  </td>
                  <td>{{ wafStateLabels[sample.waf_state] }}</td>
                  <td>
                    <strong v-if="sample.is_anchor">{{ fixedApproval ? '触发审批' : '研判触发' }} · </strong>{{ approvalSampleName(index) }}
                    <el-button class="approval-request-id mono" link type="primary" :title="sample.request_id"
                      :aria-label="`核对 ${approvalSampleName(index)} ${sample.request_id}`"
                      @click="openApprovalSample(sample, index)">{{ sample.request_id.slice(0, 8) }}</el-button>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>
        <details class="evidence-item">
          <summary>查看授权原始记录</summary>
          <p class="mono evidence-id">控制 ID {{ control.control_id }}</p>
          <p>批准 {{ date(control.approved_at) }} · 加载 {{ date(control.loaded_at) }}</p>
          <p>计划到期 {{ date(control.expires_at) }} · 撤销 {{ date(control.revoked_at) }}</p>
          <template v-if="control.approval">
            <p>{{ label(control.approval.method) }} · {{ control.evidence_count }} 条观测 · 窗口起点 {{ date(control.approval.window_start) }}</p>
            <p>{{ control.approval.checks.map(label).join(' · ') }}</p>
          </template>
          <p v-else>此控制未保存完整的授权引用。</p>
        </details>
      </div>
      <section v-if="request || requestBusy || requestError" ref="requestSection" v-loading="requestBusy" class="evidence-request">
        <h3>{{ requestName ? `${requestName} · 请求回执` : '请求证据' }}</h3>
        <p v-if="requestContext" class="request-context">{{ requestContext }}</p>
        <el-alert v-if="requestError" :title="requestError" type="warning" :closable="false" />
        <RequestEvidencePanel v-if="request" :request="request" />
      </section>
    </section>
  </el-drawer>
</template>

<script setup lang="ts">
import { computed, nextTick, ref, watch } from 'vue'
import { getApiErrorMessage } from '@/api/client'
import RequestEvidencePanel from './RequestEvidencePanel.vue'
import { getControlEvidence, getRequestEvidence, getReviewEvidence } from '@/api/webEvidence'
import type { ApprovalSample, ControlEvidence, RequestEvidence, ReviewEvidence } from '@/api/webEvidence'

const props = defineProps<{ selection: { kind: 'review' | 'control' | 'request'; id: string; requestId?: string } | null }>()
defineEmits<{ close: []; control: [id: string] }>()
const review = ref<ReviewEvidence | null>(null)
const control = ref<ControlEvidence | null>(null)
const request = ref<RequestEvidence | null>(null)
const error = ref('')
const requestError = ref('')
const requestName = ref('')
const requestContext = ref('')
const busy = ref(false)
const requestBusy = ref(false)
const requestSection = ref<HTMLElement | null>(null)
const approvalSection = ref<HTMLElement | null>(null)
let selectionRevision = 0
let requestRevision = 0

const labels: Record<string, string> = {
  monitor: '继续观察', rate_limit: '会话限速', allow: '继续转发', challenge: '验证挑战',
  shadow_mode: '影子模式，未授权执行', missing_independent_evidence: '缺少独立处置证据',
  stale_directory_links: '目录坏链已归因', insufficient_evidence: '证据不足',
  monitor_only: '策略确认继续观察',
  fresh_window: '窗口新鲜度通过', trusted_session: '会话绑定通过', no_existing_control: '无重叠控制',
  success_threshold: '达到成功请求阈值', summary_hash: '摘要哈希一致', recomputed_404_threshold: '404 阈值重算通过',
  sustained_route_window: '同路由成功请求跨度通过',
  recent_session_successes: '固定规则按同一会话近期成功请求计数', verified_web_review: '异步研判后重算校验',
  approved: '批准', active: '已加载', expired: '已到期', revoked: '已撤销',
  confirmed: '入口与业务侧一致', unrecorded: '尚无记录', pending: '证据待补齐', conflict: '证据冲突',
  application: '应用观测', permission: '应用权限校验', waf: 'Coraza 审计',
  waf_at_snapshot: '冻结时的 Coraza 审计覆盖', directory: '应用观测与目录发布',
  directory_at_snapshot: '冻结时尚无可关联目录', route_baseline: '历史成功应用请求',
  allowed: '允许', denied: '拒绝', expired_share: '分享过期', revoked_grant: '授权撤销',
}
const fieldLabels: Record<string, string> = {
  observed_count: '观测请求数', not_found_count: '404 次数', distinct_not_found_paths: '不同缺失路径数',
  success_count: '成功请求数', waf_coverage: 'WAF 覆盖', waf_no_match_count: '已确认无命中',
  waf_matched_count: '已确认有命中', waf_unknown_count: '尚无完整 WAF 证据', waf_rule_ids: '命中规则',
  served_link_404_count: '已发布链接产生的 404', unknown_link_404_count: '来源未知的 404',
  retired_404_count: '退役资源的 404', unlisted_404_count: '未登记资源的 404',
  distinct_unlisted_paths: '不同未登记资源', unlisted_span_ms: '未登记资源访问跨度（毫秒）',
  permission_denial_count: '权限拒绝数', distinct_denied_resources: '被拒绝的不同资源',
  distinct_unexplained_resources: '无解释拒绝资源', expired_share_denial_count: '分享过期拒绝',
  revoked_grant_denial_count: '授权撤销拒绝', permission_allowed_count: '权限校验通过',
  first_half_requests: '前 30 秒请求', second_half_requests: '后 30 秒请求',
  client_error_count: '4xx 次数', baseline_p95_per_half: '路由基线 p95',
  baseline_peer_sessions: '历史成功会话', truncated: '统计采样上限',
}
function date(value: string | null) { return value ? new Date(value).toLocaleString('zh-CN') : '—' }
function day(value: string) { return new Date(value).toLocaleDateString('zh-CN') }
function time(value: string) { return new Date(value).toLocaleTimeString('zh-CN', { hour12: false }) }
function preciseTime(value: string) {
  return `${time(value)}.${String(new Date(value).getMilliseconds()).padStart(3, '0')}`
}
function label(value: string | null) { return value ? labels[value] || value : '—' }
function formatValue(value: ReviewEvidence['values'][string] | undefined) {
  if (Array.isArray(value)) return value.length ? value.join('、') : '无'
  if (typeof value === 'boolean') return value ? '是' : '否'
  return value ?? '—'
}
const endedBy = computed(() => control.value?.revoked_at ? '撤销' : control.value?.state === 'expired' ? '到期' : '')
const controlHeadline = computed(() => {
  const item = control.value
  if (!item) return ''
  if (item.first_limit.state !== 'confirmed') return 'A 的限速效果待核验'
  if (item.first_limit_waf === 'interrupted') return 'A 收到 429，需核对处置来源'
  if (!endedBy.value) return 'A 已触发限速'
  return item.recovery.state === 'confirmed'
    ? `A 已限速，${endedBy.value}后已恢复`
    : `A 曾触发限速，${endedBy.value}后恢复待核验`
})
const controlReason = computed(() => {
  const item = control.value
  if (!item) return ''
  const scope = '策略的控制范围是 A 这一个可信会话。'
  if (item.approval?.method === 'recent_session_successes') {
    const seconds = (Date.parse(item.approved_at) - Date.parse(item.approval.window_start)) / 1000
    const window = seconds > 0 ? `近 ${Number(seconds.toFixed(2))} 秒` : '校验窗口内'
    const sustained = item.approval.checks.includes('sustained_route_window')
    return `固定规则确认 A 在${window}有 ${item.evidence_count} 次成功请求${sustained ? '，同路由首末请求至少相隔 5 秒' : ''}，达到会话限速阈值。${scope}`
  }
  if (item.approval?.method === 'verified_web_review') {
    return `研判给出限速建议后，策略中心重算并验证了 A 的会话证据。${scope}`
  }
  return `${scope} 这条记录缺少完整的授权依据。`
})
const fixedApproval = computed(() => control.value?.approval?.method === 'recent_session_successes')
const behavior = computed(() => control.value?.behavior)
const behaviorHeadline = computed(() => {
  const evidence = behavior.value
  if (!evidence?.request_count) return '缺少应用观测'
  if (evidence.truncated) return '采样不完整，需补查'
  if (evidence.distinct_missing_resources || evidence.permission_denials || evidence.waf_matches ||
      evidence.waf_interruptions || (evidence.peer_5xx_sessions ?? 0) > 0) return '存在待复核信号'
  return '攻击证据不足'
})
const behaviorSummary = computed(() => {
  const evidence = behavior.value
  if (!evidence?.request_count) return '当前无法还原会话 A 在批准前的请求行为。'
  const span = evidence.request_count > 1 && evidence.first_at && evidence.last_at
    ? `，首末相隔约 ${Date.parse(evidence.last_at) - Date.parse(evidence.first_at)} 毫秒` : ''
  return `批准前的规则窗口内，应用${evidence.truncated ? '在保留样本中' : ''}记录到 A 的 ${evidence.request_count} 条不同请求${span}。`
})
const statusSummary = computed(() => Object.entries(behavior.value?.status_counts ?? {})
  .map(([status, count]) => `${status} × ${count}`).join('、'))
const routeSummary = computed(() => {
  const evidence = behavior.value
  if (!evidence) return ''
  const routes = Object.entries(evidence.route_counts).map(([route, count]) => `${route} × ${count}`)
  if (evidence.unknown_route_count) routes.push(`未知路由 × ${evidence.unknown_route_count}`)
  return routes.join('、')
})
const peerSummary = computed(() => {
  const evidence = behavior.value
  if (evidence?.peer_sessions == null) return '无法核验同窗口独立会话'
  if (!evidence.peer_sessions) return '批准前同窗口内无其他可信会话样本'
  return `批准前同窗口内有 ${evidence.peer_sessions} 个其他可信会话，其中 ${evidence.peer_5xx_sessions} 个出现 5xx`
})
const resolvedApprovalCount = computed(() => control.value?.approval_samples.filter(sample => sample.application).length ?? 0)
const matchedApprovalCount = computed(() => control.value?.approval_samples.filter(sample =>
  sample.application && sample.ingress?.status_code === sample.application.status_code,
).length ?? 0)
function showApprovalEvidence() {
  approvalSection.value?.focus({ preventScroll: true })
  approvalSection.value?.scrollIntoView({ block: 'start' })
}
function approvalSampleName(index: number) {
  return `${fixedApproval.value ? '计数请求' : '授权样本'} ${index + 1}`
}
const wafStateLabels: Record<ApprovalSample['waf_state'], string> = {
  no_match: '无规则命中', matched: '有规则命中', interrupted: '记录了中断',
  incomplete: '审计不完整', missing: '尚无关联审计',
}
function openApprovalSample(sample: ApprovalSample, index: number) {
  let context = '审批保存了这个请求的引用，当前缺少符合授权条件的应用观测。'
  if (sample.application) {
    context = `应用记录会话 A 在授权窗口内收到 HTTP ${sample.application.status_code}，此请求用于${
      fixedApproval.value ? '固定规则的成功请求计数' : '策略的 404 重算'}。`
    if (sample.is_anchor) context += fixedApproval.value ? '它触发了本次审批。' : '它触发了本次研判。'
  }
  return loadRequest(sample.request_id, approvalSampleName(index), context)
}
const wafDescriptions: Record<ControlEvidence['first_limit_waf'], string> = {
  no_match: 'Coraza 审计确认无规则命中。',
  matched: 'Coraza 同时记录了规则命中。',
  interrupted: 'Coraza 审计记录了请求中断，归因需核对。',
  incomplete: 'Coraza 审计不完整。',
  missing: 'Coraza 审计尚未采集。',
}
const outcomeSteps = computed(() => {
  const item = control.value
  if (!item) return []
  const { first_limit: first, comparison: peer, recovery } = item
  const sameRoute = first.route_group && first.route_group === peer.route_group
  const ended = endedBy.value
  return [
    { name: 'A 的限速请求', title: item.first_limit_waf === 'interrupted' ? 'A 收到 429' : 'A 实际触发限速', evidence: first,
      description: item.first_limit_waf === 'interrupted' ? wafDescriptions.interrupted :
        `应用会话限速返回 429。${wafDescriptions[item.first_limit_waf]}` },
    { name: '对照会话 B', title: '对照会话 B 正常通过', evidence: peer,
      description: `A 受限期间，独立会话 B ${sameRoute ? `访问同一路由组（${peer.route_group}）` : '发起对照请求'}并成功。` },
    { name: 'A 的恢复请求', title: ended ? `A 在${ended}后恢复访问` : 'A 恢复访问', evidence: recovery,
      description: `A 在控制${ended || '结束'}后再次访问${recovery.route_group ? `路由组（${recovery.route_group}）` : '服务'}并成功。` },
  ].map(step => step.evidence.state === 'confirmed' ? step : {
    ...step, title: `${step.name} · ${label(step.evidence.state)}`,
    description: step.evidence.state === 'conflict' ? '采集结果与预期不一致，需要核对回执。' :
      step.evidence.state === 'pending' ? '等待入口与应用两侧的回执核验。' : '尚未记录可用于核验的请求。',
  })
})

async function loadRequest(id: string, name = '', context = '') {
  const revision = ++requestRevision
  request.value = null
  requestName.value = name
  requestContext.value = context
  requestError.value = ''
  requestBusy.value = true
  await nextTick()
  requestSection.value?.scrollIntoView({ block: 'nearest' })
  try {
    const data = await getRequestEvidence(id)
    if (requestRevision === revision) request.value = data
  } catch (cause) {
    if (requestRevision === revision) requestError.value = getApiErrorMessage(cause)
  } finally {
    if (requestRevision === revision) requestBusy.value = false
  }
}

watch(() => props.selection, async (selection) => {
  const revision = ++selectionRevision
  ++requestRevision
  review.value = null
  control.value = null
  request.value = null
  requestName.value = ''
  requestContext.value = ''
  error.value = ''
  requestError.value = ''
  requestBusy.value = false
  busy.value = !!selection
  if (!selection) return
  try {
    if (selection.kind === 'review') {
      const data = await getReviewEvidence(selection.id)
      if (revision === selectionRevision) review.value = data
    } else if (selection.kind === 'control') {
      const data = await getControlEvidence(selection.id)
      if (revision === selectionRevision) control.value = data
    } else {
      await loadRequest(selection.id)
    }
    if (revision === selectionRevision && selection.kind === 'review' && selection.requestId) {
      await loadRequest(selection.requestId)
    }
  } catch (cause) {
    if (revision === selectionRevision) error.value = getApiErrorMessage(cause)
  } finally {
    if (revision === selectionRevision) busy.value = false
  }
})
</script>

<style scoped>
.evidence-drawer { min-height: 160px; }
.evidence-id { overflow-wrap: anywhere; }
.evidence-item { padding: 10px 0; border-bottom: 1px solid var(--border); }
.evidence-item p { margin: 6px 0; }
.evidence-item summary { cursor: pointer; color: var(--primary); }
.case-header { margin-bottom: 16px; }
.case-header h2 { margin: 0 0 5px; font-size: 23px; color: var(--text); }
.case-header p, .case-outcome-meta { color: var(--muted); font-size: 13px; }
.case-assessment { padding: 12px 14px; margin-bottom: 10px; border: 1px solid var(--border); border-radius: 8px; }
.case-assessment h3 { margin: 0 0 5px; font-size: 16px; color: var(--text); }
.case-assessment p { margin: 0; line-height: 1.5; }
.behavior-facts { margin: 8px 0 0; }
.behavior-facts div { display: grid; grid-template-columns: 86px minmax(0, 1fr); gap: 6px; padding: 3px 0; font-size: 13px; }
.behavior-facts dt { margin: 0; }
.behavior-facts dd { margin: 0; overflow-wrap: anywhere; }
.case-reason { padding: 12px 14px; background: var(--primary-soft); border-radius: 8px; }
.case-reason h3, .case-outcome h3 { margin: 0; font-size: 15px; color: var(--text); }
.case-reason p, .case-outcome p { margin: 4px 0 0; line-height: 1.5; }
.case-outcomes { list-style: none; padding: 0; margin: 12px 0 8px; display: grid; gap: 8px; }
.case-outcome { padding: 8px 12px; border: 1px solid var(--border); border-left-width: 3px; border-radius: 8px; }
.case-outcome[data-state='confirmed'] { border-left-color: var(--success); }
.case-outcome[data-state='conflict'] { border-left-color: var(--danger); }
.case-outcome-heading, .case-outcome-meta { display: flex; align-items: center; flex-wrap: wrap; gap: 8px 12px; }
.case-outcome-heading { justify-content: space-between; }
.approval-section { margin: 16px 0 4px; scroll-margin: 12px; }
.approval-section h3 { margin: 0 0 6px; color: var(--text); font-size: 16px; }
.approval-section p { margin: 4px 0; line-height: 1.5; }
.approval-summary { color: var(--muted); font-size: 13px; }
.approval-table-wrap { overflow-x: auto; margin: 8px 0; }
.approval-table { border-collapse: collapse; text-align: left; width: 100%; font-size: 13px; }
.approval-table th, .approval-table td { padding: 7px 8px; border-bottom: 1px solid var(--border); }
.approval-table th { color: var(--text); background: var(--content-bg); font-weight: 600; }
.approval-table td small { display: block; margin-top: 2px; color: var(--muted); }
.approval-table time { white-space: nowrap; font-variant-numeric: tabular-nums; }
.approval-anchor { background: var(--primary-soft); }
.approval-request-id { display: block; font-size: 12px; }
.evidence-request { margin-top: 18px; padding: 14px; background: var(--content-bg); border-radius: 8px; }
.request-context { margin: 8px 0; }
dt { margin-top: 10px; font-weight: 600; }
dd { margin: 4px 0 0; }
.muted { color: var(--muted); }
</style>
