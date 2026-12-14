<template>
  <div class="page-stack">
    <div class="section-heading">
      <div>
        <h2>{{ tab === 'comparison' ? '实验结果' : tab === 'services' ? '受保护服务画像' :
          tab === 'controls' ? '处置回查' : 'Web 研判记录' }}</h2>
        <p v-if="tab === 'reviews'">按告警追踪模型建议、策略审批和目标服务的处置证据。</p>
      </div>
      <el-button :icon="Refresh" :loading="busy" @click="reload">刷新</el-button>
    </div>

    <el-tabs v-model="tab" class="workbench-tabs">
      <el-tab-pane label="受保护服务" name="services">
        <ProtectedServicePanel v-if="tab === 'services'" ref="protectedService" />
      </el-tab-pane>
      <el-tab-pane label="处置回查" name="controls">
        <section v-loading="controlsBusy" class="panel comparison-panel">
          <el-alert v-if="controlsError" :title="controlsError" type="error" :closable="false" />
          <el-empty v-else-if="!controls.length && !controlsBusy" description="暂无会话控制" :image-size="70" />
          <el-table v-else :data="controls" stripe row-key="control_id">
            <el-table-column label="控制 ID" prop="control_id" min-width="220" />
            <el-table-column label="批准时间" min-width="170">
              <template #default="{ row }">{{ date(row.approved_at) }}</template>
            </el-table-column>
            <el-table-column label="状态" min-width="90">
              <template #default="{ row }">{{ label(row.state) }}</template>
            </el-table-column>
            <el-table-column label="证据" width="110">
              <template #default="{ row }">
                <el-button link type="primary" @click="openEvidence('control', row.control_id)">查看结论</el-button>
              </template>
            </el-table-column>
          </el-table>
          <h4>Coraza 原生拒绝</h4>
          <el-empty v-if="!wafRejections.length && !controlsBusy" description="暂无 WAF 原生拒绝" :image-size="70" />
          <el-table v-else :data="wafRejections" stripe row-key="coraza_transaction_id">
            <el-table-column label="原生事务" prop="coraza_transaction_id" min-width="145" />
            <el-table-column label="入口状态" min-width="100">
              <template #default="{ row }">{{ row.ingress_status ?? '待采集' }}</template>
            </el-table-column>
            <el-table-column label="命中规则" min-width="150">
              <template #default="{ row }">{{ row.rule_ids.join('、') || '暂无规则 ID' }}</template>
            </el-table-column>
            <el-table-column label="证据" width="110">
              <template #default="{ row }">
                <el-button v-if="row.request_id" link type="primary" @click="openEvidence('request', row.request_id)">
                  查看请求
                </el-button>
                <span v-else class="text-muted">请求未绑定</span>
              </template>
            </el-table-column>
          </el-table>
        </section>
      </el-tab-pane>
      <el-tab-pane label="处置记录" name="reviews">
        <div class="review-grid">
          <section v-loading="busy" class="panel review-list" aria-label="研判列表">
            <div class="panel-heading">
              <h3>近期研判</h3>
              <span class="text-muted">{{ total }} 条</span>
            </div>
            <el-alert v-if="listError" :title="listError" type="error" :closable="false" />
            <el-empty v-else-if="!rows.length && !busy" description="暂无 Web 研判记录" :image-size="70" />
            <ul v-else class="review-items">
              <li v-for="row in rows" :key="row.analysis_id">
                <button class="review-row" type="button"
                  :aria-pressed="row.analysis_id === selectedId" @click="select(row.analysis_id)">
                  <span class="review-row-main">
                    <strong>{{ row.event_id.startsWith('web:route-deviation:') ? '路由会话偏离' :
                      row.event_id.startsWith('web:permission-denial:') ? '重复权限拒绝' :
                      row.request_payload ? '重复访问缺失资源' : 'Web 会话告警' }}</strong>
                    <span class="review-status">{{ label(row.status) }}</span>
                  </span>
                  <span class="review-row-meta">{{ date(row.created_at) }} · {{ row.model || '会话观测' }}</span>
                </button>
              </li>
            </ul>
            <el-pagination v-if="total > 20" small layout="prev, pager, next"
              :page-size="20" :total="total" v-model:current-page="page" @current-change="loadList(false)" />
          </section>

          <section v-loading="detailBusy" class="panel review-detail" aria-label="研判详情">
            <el-alert v-if="detailError" :title="detailError" type="error" :closable="false" />
            <el-empty v-else-if="!detail && !detailBusy" description="选择一条研判记录查看证据" :image-size="80" />
            <template v-else-if="detail">
              <div class="panel-heading">
                <div>
                  <h3>处置详情</h3>
                  <p class="mono review-id">
                    <a :href="eventUrl(detail.event_id)" target="_blank" rel="noopener" title="查看原始告警">
                      {{ detail.event_id }}
                    </a>
                  </p>
                </div>
                <span class="review-status" :class="{ 'verified-status': detail.actual_action === 'rate_limit' }">
                  {{ detail.actual_action === 'rate_limit' ? '已验证限速' : detail.control_id ? '等待处置证据' : '未新增处置' }}
                </span>
              </div>
              <ReviewRequestTable :evidence="reviewEvidence" :error="reviewEvidenceError"
                @request="openEvidence('request', $event)" />
              <dl class="decision-grid">
                <div><dt>建议</dt><dd>{{ label(detail.response?.action) }}</dd></div>
                <div><dt>策略中心决定</dt><dd>{{ label(detail.decision_action) }}</dd></div>
                <div><dt>控制状态</dt><dd>{{ label(detail.control_state) }}</dd></div>
                <div v-if="detail.response?.assessment"><dt>影子判定</dt><dd>{{ label(detail.response.assessment) }}</dd></div>
              </dl>
              <p v-if="detail.response?.reason" class="review-reason">{{ detail.response.reason }}</p>
              <p v-if="detail.failure_reason" class="review-reason review-note">{{ label(detail.failure_reason) }}</p>
              <p v-if="detail.directory_alert_event_id" class="text-muted">
                <a :href="eventUrl(detail.directory_alert_event_id)" target="_blank" rel="noopener">
                  查看目录坏链告警 {{ detail.directory_version }}
                </a>
              </p>

              <h4>脱敏摘要</h4>
              <div v-if="detail.request_payload" class="summary-block">
                <template v-if="detail.request_payload.schema_version === 'route-deviation-v1'">
                  <p v-if="detail.route_group" class="text-muted">路由组 {{ detail.route_group }}</p>
                  <dl class="decision-grid summary-values">
                    <div><dt>前 30 秒请求</dt><dd>{{ detail.request_payload.first_half_requests }}</dd></div>
                    <div><dt>后 30 秒请求</dt><dd>{{ detail.request_payload.second_half_requests }}</dd></div>
                    <div><dt>路由基线 p95</dt><dd>{{ detail.request_payload.baseline_p95_per_half }}</dd></div>
                    <div><dt>历史成功会话</dt><dd>{{ detail.request_payload.baseline_peer_sessions }}</dd></div>
                    <div><dt>4xx 响应</dt><dd>{{ detail.request_payload.client_error_count }}</dd></div>
                  </dl>
                </template>
                <template v-else-if="detail.request_payload.schema_version === 'permission-context-v1'">
                  <p class="text-muted">{{ detail.request_payload.window_seconds }} 秒权限观测窗口</p>
                  <dl class="decision-grid summary-values">
                    <div><dt>权限拒绝</dt><dd>{{ detail.request_payload.permission_denial_count }}</dd></div>
                    <div><dt>被拒绝的不同资源</dt><dd>{{ detail.request_payload.distinct_denied_resources }}</dd></div>
                    <div><dt>原因未解释的不同资源</dt><dd>{{ detail.request_payload.distinct_unexplained_resources }}</dd></div>
                    <div><dt>分享过期拒绝</dt><dd>{{ detail.request_payload.expired_share_denial_count }}</dd></div>
                    <div><dt>授权撤销拒绝</dt><dd>{{ detail.request_payload.revoked_grant_denial_count }}</dd></div>
                    <div><dt>权限校验通过</dt><dd>{{ detail.request_payload.permission_allowed_count }}</dd></div>
                  </dl>
                </template>
                <template v-else>
                <dl class="decision-grid summary-values">
                  <div><dt>观测请求</dt><dd>{{ detail.request_payload.observed_count }}</dd></div>
                  <div><dt>HTTP 404</dt><dd>{{ detail.request_payload.not_found_count }}</dd></div>
                  <div><dt>不同缺失路径</dt><dd>{{ detail.request_payload.distinct_not_found_paths }}</dd></div>
                </dl>
                <p class="text-muted">
                  {{ detail.request_payload.schema_version }} · {{ detail.request_payload.window_seconds }} 秒窗口 ·
                  {{ wafCoverageLabels[detail.request_payload.waf_coverage] }}
                </p>
                <dl v-if="detail.request_payload.waf_unknown_count !== undefined" class="decision-grid summary-values">
                  <div><dt>已确认无命中</dt><dd>{{ detail.request_payload.waf_no_match_count }}</dd></div>
                  <div><dt>已确认有命中</dt><dd>{{ detail.request_payload.waf_matched_count }}</dd></div>
                  <div><dt>尚无完整证据</dt><dd>{{ detail.request_payload.waf_unknown_count }}</dd></div>
                </dl>
                <p v-if="detail.request_payload.waf_rule_ids?.length" class="text-muted">
                  命中规则 {{ detail.request_payload.waf_rule_ids.join('、') }}
                </p>
                <dl v-if="detail.request_payload.unknown_link_404_count !== undefined" class="decision-grid summary-values">
                  <div><dt>已发布链接的 404</dt><dd>{{ detail.request_payload.served_link_404_count }}</dd></div>
                  <div><dt>来源未知的 404</dt><dd>{{ detail.request_payload.unknown_link_404_count }}</dd></div>
                </dl>
                <dl v-if="detail.request_payload.schema_version === 'context-v4'" class="decision-grid summary-values">
                  <div><dt>退役资源 404</dt><dd>{{ detail.request_payload.retired_404_count }}</dd></div>
                  <div><dt>未登记资源 404</dt><dd>{{ detail.request_payload.unlisted_404_count }}</dd></div>
                  <div><dt>不同未登记资源</dt><dd>{{ detail.request_payload.distinct_unlisted_paths }}</dd></div>
                  <div><dt>未登记资源访问跨度</dt><dd>{{ detail.request_payload.unlisted_span_ms }} ms</dd></div>
                </dl>
                </template>
                <details v-if="detail.summary_hash">
                  <summary>摘要校验与请求标识</summary>
                  <p class="mono review-id">{{ detail.summary_hash }}</p>
                  <p v-if="detail.anchor_request_id" class="mono review-id">{{ detail.anchor_request_id }}</p>
                </details>
              </div>
              <p v-else class="text-muted">暂无摘要</p>
              <p v-if="detail.inference" class="text-muted">
                {{ detail.model || label(detail.inference.provider) }} · {{ detail.inference.duration_ms }} ms
                <template v-if="detail.inference.usage">
                  · 输入 {{ detail.inference.usage.input_tokens }} / 输出 {{ detail.inference.usage.output_tokens }} tokens
                </template>
              </p>
              <h4>处置时间线</h4>
              <el-button link type="primary" @click="openEvidence('review', detail.analysis_id)">查看摘要来源与校验</el-button>
              <el-button v-if="detail.control_id" link type="primary" @click="openEvidence('control', detail.control_id)">
                查看控制核验
              </el-button>
              <ol class="timeline">
                <li v-for="entry in timeline" :key="entry.name" :class="{ 'timeline-confirmed': entry.verified }">
                  <div>
                    <el-button link type="primary" @click="openEvidence(
                      entry.verified && detail.control_id ? 'control' : 'review',
                      entry.verified && detail.control_id ? detail.control_id : detail.analysis_id,
                      entry.verified && detail.control_id ? undefined : entry.evidence || undefined,
                    )">{{ entry.name }}</el-button>
                    <time :datetime="entry.at">{{ date(entry.at) }}</time>
                  </div>
                </li>
              </ol>
              <p v-if="detail.expires_at && ['approved', 'active'].includes(detail.control_state || '')"
                class="text-muted">计划到期 {{ date(detail.expires_at) }}</p>
            </template>
          </section>
        </div>
      </el-tab-pane>

      <el-tab-pane label="对照实验" name="comparison">
        <section v-loading="reportBusy" class="panel comparison-panel">
          <div class="panel-heading">
            <div>
              <h3>同批标注会话对照</h3>
              <p v-if="report">{{ report.dataset_version }} · {{ date(report.completed_at) }} · 模拟会话</p>
            </div>
            <a v-if="report" :href="`/evidence/${comparisonFile}`" target="_blank" rel="noopener">查看验收记录</a>
          </div>
          <el-alert v-if="reportError" :title="reportError" type="error" :closable="false" />
          <el-empty v-else-if="!report && !reportBusy" description="暂无已归档的对照实验" :image-size="80" />
          <template v-else-if="report">
            <el-table v-if="report.arms.llm.shadow_findings" :data="comparisonRows" stripe>
              <el-table-column prop="name" label="实验组" min-width="145" />
              <el-table-column label="标出有害" min-width="105">
                <template #default="{ row }">{{ row.shadow?.harmful_marked.length }} / {{ row.harmful_sessions }}</template>
              </el-table-column>
              <el-table-column label="漏标" min-width="75">
                <template #default="{ row }">{{ row.shadow?.harmful_missed.length }}</template>
              </el-table-column>
              <el-table-column label="正常误标" min-width="105">
                <template #default="{ row }">{{ row.shadow?.normal_marked.length }} / {{ row.normal_sessions }}</template>
              </el-table-column>
              <el-table-column label="正常拟限速" min-width="105">
                <template #default="{ row }">{{ row.normalProposals }} / {{ row.normal_sessions }}</template>
              </el-table-column>
              <el-table-column label="研判 p95" min-width="100">
                <template #default="{ row }">{{ ms(row.review_p95_ms) }}</template>
              </el-table-column>
            </el-table>
            <el-table v-else :data="comparisonRows" stripe>
              <el-table-column prop="name" label="实验组" min-width="142" />
              <el-table-column label="处置有害会话" min-width="120">
                <template #default="{ row }">{{ row.harmful_controlled }} / {{ row.harmful_sessions }}</template>
              </el-table-column>
              <el-table-column prop="additional_harmful" label="较仅 WAF 新增" min-width="130" />
              <el-table-column label="误限正常会话" min-width="128">
                <template #default="{ row }">{{ row.normal_rate_limited }} / {{ row.normal_sessions }}</template>
              </el-table-column>
              <el-table-column prop="normal_waf_rejected" label="WAF 误拒正常" min-width="126" />
              <el-table-column label="请求 p95" min-width="100">
                <template #default="{ row }">{{ ms(row.request_p95_ms) }}</template>
              </el-table-column>
              <el-table-column label="研判 p95" min-width="100">
                <template #default="{ row }">{{ ms(row.review_p95_ms) }}</template>
              </el-table-column>
              <el-table-column label="首次限速 p95" min-width="120">
                <template #default="{ row }">{{ ms(row.first_limit_p95_ms) }}</template>
              </el-table-column>
              <el-table-column label="模型费用估算" min-width="140">
                <template #default="{ row }">
                  {{ row.cloud_cost_usd === null ? '部分用量缺失' : usd(row.cloud_cost_usd) }}
                </template>
              </el-table-column>
            </el-table>
            <p v-if="report.arms.llm.shadow_findings" class="text-muted comparison-foot">
              模型调用 {{ report.arms.llm.metrics.model_calls ?? report.arms.llm.metrics.cloud_calls }} 次 ·
              超时 {{ report.arms.llm.metrics.model_timeouts ?? report.arms.llm.metrics.cloud_timeouts }} 次 ·
              输入 {{ report.arms.llm.shadow_findings.model_input_tokens }} / 输出 {{ report.arms.llm.shadow_findings.model_output_tokens }} tokens。
              拟限速是影子结果。
            </p>
            <p v-else class="text-muted comparison-foot">
              模型调用 {{ report.arms.llm.metrics.cloud_calls }} 次 · 超时 {{ report.arms.llm.metrics.cloud_timeouts }} 次 ·
              已定价 {{ report.arms.llm.metrics.cloud_priced_calls }} 次 ·
              输入 {{ report.arms.llm.metrics.input_tokens_reported }} / 输出 {{ report.arms.llm.metrics.output_tokens_reported }} tokens。
              <a :href="report.price_source" target="_blank" rel="noopener">公开计价</a>
            </p>
          </template>
        </section>
      </el-tab-pane>
    </el-tabs>
    <WebEvidenceDrawer :selection="evidenceSelection" @close="evidenceSelection = null"
      @control="openEvidence('control', $event)" />
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { Refresh } from '@element-plus/icons-vue'
import { useRoute, useRouter } from 'vue-router'

import { getComparisonReport, getWebReview, listWebReviews } from '@/api/analysis'
import type { ComparisonReport, WebReview } from '@/api/analysis'
import { apiBaseUrl, getApiErrorMessage } from '@/api/client'
import ProtectedServicePanel from './ProtectedServicePanel.vue'
import ReviewRequestTable from './ReviewRequestTable.vue'
import WebEvidenceDrawer from './WebEvidenceDrawer.vue'
import {
  getReviewEvidence, listEvidenceControls, listWafRejections, type ControlEvidenceRow, type ReviewEvidence, type WafRejectionRow,
} from '@/api/webEvidence'

const route = useRoute()
const router = useRouter()
const comparisonFile = computed(() => typeof route.query.report === 'string'
  && /^web-[a-z0-9-]+\.json$/.test(route.query.report) ? route.query.report : 'web-comparison.json')
const tab = ref(route.query.view === 'comparison' ? 'comparison' :
  route.query.view === 'services' ? 'services' : route.query.view === 'controls' ? 'controls' : 'reviews')
const protectedService = ref<InstanceType<typeof ProtectedServicePanel> | null>(null)
const controls = ref<ControlEvidenceRow[]>([])
const wafRejections = ref<WafRejectionRow[]>([])
const controlsBusy = ref(false)
const controlsError = ref('')
const evidenceSelection = ref<{ kind: 'review' | 'control' | 'request'; id: string; requestId?: string } | null>(null)
const rows = ref<WebReview[]>([])
const detail = ref<WebReview | null>(null)
const reviewEvidence = ref<ReviewEvidence | null>(null)
const reviewEvidenceError = ref('')
const report = ref<ComparisonReport | null>(null)
const page = ref(1)
const total = ref(0)
const busy = ref(false)
const detailBusy = ref(false)
const reportBusy = ref(false)
const listError = ref('')
const detailError = ref('')
const reportError = ref('')
const selectedId = computed(() => typeof route.query.review === 'string' ? route.query.review : '')
let detailRevision = 0

const wafCoverageLabels = {
  unavailable: 'WAF 证据未接入历史摘要',
  unknown: '尚未采集到完整 WAF 证据',
  partial: '已采集部分 WAF 证据',
  complete: '已采集完整 WAF 证据',
}

const names: Record<string, string> = {
  waf: '仅 WAF', threshold: 'WAF＋固定阈值', llm: 'WAF＋LLM',
  queued: '排队中', processing: '研判中', completed: '已完成', skipped: '已跳过', failed: '失败',
  allow: '继续转发', monitor: '继续观察', rate_limit: '会话限速', challenge: '会话挑战',
  suspicious: '疑似异常', explained: '有业务原因', inconclusive: '证据不足',
  approved: '已批准', active: '已加载', expired: '已到期', revoked: '已撤销',
  deepseek: 'DeepSeek', openai: 'OpenAI', stub: '测试桩',
  model_timeout: '模型超时', model_unavailable: '模型服务不可用', invalid_model_output: '输出格式无效',
  insufficient_evidence: '证据不足', untrusted_session: '会话无法确认', context_unavailable: '摘要不可用',
  stale_directory_links: '目录已发布的链接失效', missing_independent_evidence: '缺少独立处置证据',
  shadow_mode: '影子模式', existing_control: '已有控制', stale_evidence: '证据过期',
  evidence_binding_failed: '证据绑定未通过', challenge_unavailable: '挑战尚未启用',
  deadline_exceeded: '超过任务截止时间', attempts_exhausted: '已达到领取次数上限',
}
function label(value?: string | null) {
  return value ? names[value] || value : '—'
}
const clock = new Intl.DateTimeFormat('zh-CN', {
  year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit',
})
function date(value: string) { return clock.format(new Date(value)) }
function ms(value: number | null) { return value === null ? '—' : `${value.toFixed(1)} ms` }
function usd(value: number) { return `$${value === 0 ? '0' : value.toFixed(6)}` }
function eventUrl(id: string) { return `${apiBaseUrl.replace(/\/$/, '')}/events/${encodeURIComponent(id)}` }

const timeline = computed(() => {
  const row = detail.value
  if (!row) return []
  return [
    { name: '告警入队', at: row.created_at, evidence: row.anchor_request_id },
    { name: 'Worker 领取', at: row.started_at },
    { name: '冻结摘要', at: row.summary_at },
    { name: '研判结束', at: row.decided_at },
    { name: '策略批准', at: row.approved_at, evidence: row.control_id },
    { name: '业务入口加载', at: row.loaded_at },
    { name: row.actual_action === 'rate_limit' ? '入口与业务限速已核验' : '业务端报告限速',
      at: row.first_limited_at, evidence: row.first_limited_request_id, verified: row.actual_action === 'rate_limit' },
    { name: '策略撤销', at: row.revoked_at },
    { name: '策略到期', at: row.control_state === 'expired' ? row.expires_at : null },
    { name: row.recovery_verified ? '入口与业务恢复已核验' : '业务端报告恢复',
      at: row.restored_at, evidence: row.restored_request_id, verified: row.recovery_verified },
  ].flatMap(entry => entry.at ? [{ ...entry, at: entry.at }] : [])
    .sort((a, b) => Date.parse(a.at) - Date.parse(b.at))
})
const comparisonRows = computed(() => {
  const data = report.value
  return data ? (['waf', 'threshold', 'llm'] as const).map(arm => {
    const { metrics, shadow_findings: shadow } = data.arms[arm]
    const proposals = new Set([...(shadow?.fixed_rate_limit_proposals ?? []), ...(shadow?.review_rate_limit_proposals ?? [])])
    return { ...metrics, shadow, normalProposals: shadow?.normal_marked.filter(id => proposals.has(id)).length ?? 0,
      name: shadow && arm === 'llm' ? '完整 Web 系统' : names[arm] }
  }) : []
})

function select(id: string) {
  return router.replace({ query: { ...route.query, review: id } })
}
async function loadList(autoSelect: boolean) {
  busy.value = true
  listError.value = ''
  try {
    const data = await listWebReviews((page.value - 1) * 20)
    rows.value = data.items
    total.value = data.total
    const first = data.items[0]
    if (autoSelect && !selectedId.value && first) await select(first.analysis_id)
  } catch (error) {
    listError.value = getApiErrorMessage(error)
  } finally {
    busy.value = false
  }
}
async function loadDetail(id: string) {
  const revision = ++detailRevision
  detailError.value = ''
  detail.value = null
  reviewEvidence.value = null
  reviewEvidenceError.value = ''
  detailBusy.value = !!id
  if (!id) return
  try {
    const [record, evidence] = await Promise.allSettled([getWebReview(id), getReviewEvidence(id)])
    if (revision !== detailRevision) return
    if (record.status === 'rejected') throw record.reason
    detail.value = record.value
    if (evidence.status === 'fulfilled') reviewEvidence.value = evidence.value
    else reviewEvidenceError.value = getApiErrorMessage(evidence.reason)
  } catch (error) {
    if (revision === detailRevision) detailError.value = getApiErrorMessage(error)
  } finally {
    if (revision === detailRevision) detailBusy.value = false
  }
}
async function loadReport() {
  reportBusy.value = true
  reportError.value = ''
  try {
    report.value = await getComparisonReport(comparisonFile.value)
  } catch (error) {
    reportError.value = getApiErrorMessage(error)
  } finally {
    reportBusy.value = false
  }
}
async function reload() {
  if (tab.value === 'services') {
    await protectedService.value?.load()
    return
  }
  if (tab.value === 'controls') {
    await loadControls()
    return
  }
  await Promise.all([loadList(true), loadDetail(selectedId.value), loadReport()])
}
async function loadControls() {
  controlsBusy.value = true
  controlsError.value = ''
  try {
    const [cases, rejections] = await Promise.all([listEvidenceControls(), listWafRejections()])
    controls.value = cases
    wafRejections.value = rejections
  } catch (error) {
    controlsError.value = getApiErrorMessage(error)
  } finally {
    controlsBusy.value = false
  }
}
function openEvidence(kind: 'review' | 'control' | 'request', id: string, requestId?: string) {
  evidenceSelection.value = { kind, id, requestId }
}
watch(selectedId, loadDetail, { immediate: true })
watch(tab, value => { if (value === 'controls') void loadControls() }, { immediate: true })
onMounted(() => {
  if (tab.value === 'controls' && typeof route.query.case === 'string') openEvidence('control', route.query.case)
  return Promise.all([loadList(true), loadReport()])
})
</script>

<style scoped>
.review-grid { display: grid; grid-template-columns: minmax(230px, 1fr) minmax(0, 2.1fr); gap: 16px; align-items: start; }
.review-list, .review-detail, .comparison-panel { min-width: 0; padding: 20px; }
.review-items { list-style: none; padding: 0; margin: 0 0 12px; }
.review-items li + li { margin-top: 6px; }
.review-row { width: 100%; text-align: left; font: inherit; color: inherit; border: 1px solid transparent;
  background: var(--content-bg); border-radius: 8px; cursor: pointer; padding: 10px; }
.review-row:hover, .review-row[aria-pressed='true'] { border-color: var(--primary); background: var(--primary-soft); }
.review-row-main { display: flex; justify-content: space-between; align-items: center; gap: 6px; }
.review-row-meta { display: block; font-size: 12px; color: var(--muted); margin-top: 5px; }
.review-status { padding: 3px 8px; border: 1px solid var(--border); border-radius: 6px;
  background: var(--panel-bg); color: var(--muted); font-size: 12px; white-space: nowrap; }
.verified-status { background: #f0fdf4; color: #166534; border-color: #bbf7d0; }
.review-detail a { color: var(--primary); }
.decision-grid { display: grid; gap: 10px; grid-template-columns: repeat(3, minmax(0, 1fr)); margin: 0; }
.decision-grid div { background: var(--content-bg); border-radius: 8px; padding: 10px; }
.decision-grid dt { font-size: 12px; color: var(--muted); margin-bottom: 5px; }
.decision-grid dd { margin: 0; font-weight: 650; }
.review-note { color: var(--warning); }
.review-reason { overflow-wrap: anywhere; }
.review-id { overflow-wrap: anywhere; }
h4 { margin: 20px 0 10px; }
.summary-block details { margin-top: 8px; }
.summary-block summary { cursor: pointer; color: var(--primary); }
.timeline { list-style: none; padding: 0; margin: 0; }
.timeline li { padding: 7px 12px; border-left: 2px solid var(--border); }
.timeline li.timeline-confirmed { border-left-color: var(--success); }
.timeline li > div { display: flex; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.timeline time { color: var(--muted); }
.timeline code { display: block; margin-top: 4px; color: var(--muted); }
.comparison-panel a { color: var(--primary); }
.comparison-foot { line-height: 1.7; }
@media (max-width: 1100px) {
  .review-grid { grid-template-columns: minmax(0, 1fr); }
}
</style>
