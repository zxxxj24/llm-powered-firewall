<template>
  <div class="page-stack">
    <div class="section-heading">
      <div>
        <h2>{{ tab === 'comparison' ? '实验结果' : 'Web 研判记录' }}</h2>
        <p v-if="tab === 'reviews'">按告警追踪模型建议、策略审批和目标服务的处置证据。</p>
      </div>
      <el-button :icon="Refresh" :loading="busy" @click="reload">刷新</el-button>
    </div>

    <el-tabs v-model="tab" class="workbench-tabs">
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
                    <strong>{{ row.request_payload?.not_found_count === undefined ? 'Web 会话告警' : '重复访问缺失资源' }}</strong>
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
              <dl class="decision-grid">
                <div><dt>建议</dt><dd>{{ label(detail.response?.action) }}</dd></div>
                <div><dt>策略中心决定</dt><dd>{{ label(detail.decision_action) }}</dd></div>
                <div><dt>控制状态</dt><dd>{{ label(detail.control_state) }}</dd></div>
              </dl>
              <p v-if="detail.response?.reason" class="review-reason">{{ detail.response.reason }}</p>
              <p v-if="detail.failure_reason" class="review-reason review-note">{{ label(detail.failure_reason) }}</p>

              <h4>脱敏摘要</h4>
              <div v-if="detail.request_payload" class="summary-block">
                <dl class="decision-grid summary-values">
                  <div><dt>观测请求</dt><dd>{{ detail.request_payload.observed_count }}</dd></div>
                  <div><dt>HTTP 404</dt><dd>{{ detail.request_payload.not_found_count }}</dd></div>
                  <div><dt>不同缺失路径</dt><dd>{{ detail.request_payload.distinct_not_found_paths }}</dd></div>
                </dl>
                <p class="text-muted">
                  {{ detail.request_payload.schema_version }} · {{ detail.request_payload.window_seconds }} 秒窗口 ·
                  WAF 证据{{ detail.request_payload.waf_coverage === 'unavailable' ? '未接入摘要' : label(detail.request_payload.waf_coverage) }}
                </p>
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
              <ol class="timeline">
                <li v-for="entry in timeline" :key="entry.name" :class="{ 'timeline-confirmed': entry.verified }">
                  <div><strong>{{ entry.name }}</strong><time :datetime="entry.at">{{ date(entry.at) }}</time></div>
                  <code v-if="entry.evidence" class="mono review-id">{{ entry.evidence }}</code>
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
            <a v-if="report" href="/evidence/web-comparison.json" target="_blank" rel="noopener">查看验收记录</a>
          </div>
          <el-alert v-if="reportError" :title="reportError" type="error" :closable="false" />
          <el-empty v-else-if="!report && !reportBusy" description="暂无已归档的对照实验" :image-size="80" />
          <template v-else-if="report">
            <el-table :data="comparisonRows" stripe>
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
            <p class="text-muted comparison-foot">
              模型调用 {{ report.arms.llm.metrics.cloud_calls }} 次 · 超时 {{ report.arms.llm.metrics.cloud_timeouts }} 次 ·
              已定价 {{ report.arms.llm.metrics.cloud_priced_calls }} 次 ·
              输入 {{ report.arms.llm.metrics.input_tokens_reported }} / 输出 {{ report.arms.llm.metrics.output_tokens_reported }} tokens。
              <a :href="report.price_source" target="_blank" rel="noopener">公开计价</a>
            </p>
          </template>
        </section>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { Refresh } from '@element-plus/icons-vue'
import { useRoute, useRouter } from 'vue-router'

import { getComparisonReport, getWebReview, listWebReviews } from '@/api/analysis'
import type { ComparisonReport, WebReview } from '@/api/analysis'
import { apiBaseUrl, getApiErrorMessage } from '@/api/client'

const route = useRoute()
const router = useRouter()
const tab = ref(route.query.view === 'comparison' ? 'comparison' : 'reviews')
const rows = ref<WebReview[]>([])
const detail = ref<WebReview | null>(null)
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

const names: Record<string, string> = {
  waf: '仅 WAF', threshold: 'WAF＋固定阈值', llm: 'WAF＋LLM',
  queued: '排队中', processing: '研判中', completed: '已完成', skipped: '已跳过', failed: '失败',
  allow: '继续转发', monitor: '继续观察', rate_limit: '会话限速', challenge: '会话挑战',
  approved: '已批准', active: '已加载', expired: '已到期', revoked: '已撤销',
  deepseek: 'DeepSeek', openai: 'OpenAI', stub: '测试桩',
  model_timeout: '模型超时', model_unavailable: '模型服务不可用', invalid_model_output: '输出格式无效',
  insufficient_evidence: '证据不足', untrusted_session: '会话无法确认', context_unavailable: '摘要不可用',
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
    { name: '首次实际 429', at: row.first_limited_at, evidence: row.first_limited_request_id, verified: true },
    { name: '策略撤销', at: row.revoked_at },
    { name: '策略到期', at: row.control_state === 'expired' ? row.expires_at : null },
    { name: '访问恢复已验证', at: row.restored_at, evidence: row.restored_request_id, verified: true },
  ].flatMap(entry => entry.at ? [{ ...entry, at: entry.at }] : [])
    .sort((a, b) => Date.parse(a.at) - Date.parse(b.at))
})
const comparisonRows = computed(() => {
  const data = report.value
  return data ? (['waf', 'threshold', 'llm'] as const).map(arm => ({
    ...data.arms[arm].metrics, name: names[arm],
  })) : []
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
  detailBusy.value = !!id
  if (!id) return
  try {
    const record = await getWebReview(id)
    if (revision === detailRevision) detail.value = record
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
    report.value = await getComparisonReport()
  } catch (error) {
    reportError.value = getApiErrorMessage(error)
  } finally {
    reportBusy.value = false
  }
}
async function reload() {
  await Promise.all([loadList(true), loadDetail(selectedId.value), loadReport()])
}
watch(selectedId, loadDetail, { immediate: true })
onMounted(() => Promise.all([loadList(true), loadReport()]))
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
