<template>
  <div class="activity-grid" v-loading="busy">
    <section class="panel distribution-panel">
      <div class="distribution-heading">
        <div>
          <h3>严重程度分布</h3>
          <p>全部事件 · 严重度 0–10</p>
        </div>
      </div>
      <el-alert v-if="error" :title="error" type="warning" :closable="false" />
      <div class="distribution-content">
        <SeverityPieChart :counts="severityCounts" />
        <div v-if="activity" class="ranking severity-legend">
          <div class="ranking-heading"><span>严重度</span><strong>{{ severityTotal }} 条事件</strong></div>
          <ul v-if="severityItems.length" class="ranking-list">
            <li v-for="item in severityItems" :key="item.level">
              <span class="ranking-item">
                <span class="severity-label"><i :style="{ background: item.color }" />严重度 {{ item.level }}</span>
                <strong>{{ item.count }} · {{ item.percent.toFixed(1) }}%</strong>
              </span>
              <span class="rank-track" aria-hidden="true"><span :style="{ width: item.percent + '%', background: item.color }" /></span>
            </li>
          </ul>
          <p v-else class="ranking-empty">该时段暂无攻击记录</p>
        </div>
      </div>
    </section>

    <div v-if="activity" class="trend-stack">
      <ThreatTrendChart :title="firstMetric === 'attacks' ? '攻击事件趋势' : '行为告警趋势'"
        :metric="firstMetric" tone="cool" :buckets="activity.buckets" :window="activity.window" :generated-at="activity.generated_at">
        <el-radio-group v-model="firstMetric" class="trend-mode" size="small" aria-label="事件趋势维度">
          <el-radio-button value="attacks">攻击事件</el-radio-button>
          <el-radio-button value="behavioral_alerts">行为告警</el-radio-button>
        </el-radio-group>
      </ThreatTrendChart>
      <ThreatTrendChart title="入口拒绝趋势" metric="waf_rejections" tone="warm" :buckets="activity.buckets"
        :window="activity.window" :generated-at="activity.generated_at" />
    </div>
    <div v-else class="trend-stack" aria-hidden="true"><div class="panel trend-placeholder" /><div class="panel trend-placeholder" /></div>
  </div>
</template>

<script setup lang="ts">
import { computed, ref } from 'vue'
import type { ThreatActivity } from '@/api/types'
import SeverityPieChart from './SeverityPieChart.vue'
import ThreatTrendChart from './ThreatTrendChart.vue'
import { severityColor, severityLevels } from './severityPresentation'

const props = defineProps<{ activity: ThreatActivity | null; busy: boolean; error: string }>()
const firstMetric = ref<'attacks' | 'behavioral_alerts'>('attacks')

const severityCounts = computed(() => props.activity?.by_severity ?? {})
const severityTotal = computed(() => severityLevels.reduce(
  (sum, level) => sum + (severityCounts.value[String(level)] ?? 0), 0,
))
const severityItems = computed(() => {
  const total = severityTotal.value
  return severityLevels.flatMap(level => {
    const count = severityCounts.value[String(level)] ?? 0
    if (!count) return []
    return [{
      level, count, color: severityColor(level),
      percent: total ? 100 * count / total : 0,
    }]
  })
})
</script>

<style scoped>
.activity-grid { display: grid; grid-template-columns: minmax(0, 1.95fr) minmax(300px, 1fr); gap: 17px; }
.distribution-panel { display: flex; flex-direction: column; min-width: 0; padding: 20px; }
.distribution-heading { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 9px; }
.distribution-heading h3 { font-size: 16px; margin: 0; }
.distribution-heading p { margin: 3px 0 0; color: var(--muted); font-size: 11px; }
.distribution-content { flex: 1; display: grid; grid-template-columns: minmax(0, 1fr) minmax(136px, 27%); align-items: center; gap: 15px; padding: 13px 0 3px; }
.ranking { align-self: stretch; max-height: 410px; margin: 11px 0 18px; min-width: 0; overflow: auto; padding: 12px; border-radius: 7px; background: #f5f7f8; }
.ranking-heading { display: flex; justify-content: space-between; align-items: baseline; gap: 7px; margin-bottom: 12px; color: var(--muted); font-size: 11px; }
.ranking-heading strong { white-space: nowrap; color: var(--text); font-size: 12px; }
.ranking-list { display: grid; gap: 12px; margin: 0; padding: 0; list-style: none; }
.ranking-item { display: flex; justify-content: space-between; align-items: baseline; gap: 8px; }
.ranking-item span { overflow-wrap: anywhere; }
.ranking-item strong { white-space: nowrap; font-variant-numeric: tabular-nums; }
.severity-label { display: inline-flex; align-items: center; gap: 6px; }
.severity-label i { display: inline-block; width: 9px; height: 9px; flex: 0 0 auto; border-radius: 50%; }
.rank-track { display: block; height: 4px; margin-top: 6px; border-radius: 4px; background: #fff; }
.rank-track span { display: block; height: 100%; border-radius: inherit; }
.ranking-empty { margin: 0; color: var(--muted); font-size: 12px; }
.trend-stack { display: grid; grid-template-rows: 1fr 1fr; gap: 17px; }
.trend-mode :deep(.el-radio-button__inner) { padding: 5px 8px; font-size: 11px; }
.trend-placeholder { min-height: 218px; }
@media (max-width: 1090px) {
  .activity-grid { grid-template-columns: minmax(0, 1fr); }
  .trend-stack { grid-template-columns: repeat(2, minmax(0, 1fr)); grid-template-rows: auto; }
}
@media (max-width: 640px) {
  .activity-grid, .trend-stack { gap: 12px; grid-template-columns: minmax(0, 1fr); }
  .distribution-panel { padding: 13px; }
  .distribution-content { grid-template-columns: minmax(0, 1fr); gap: 9px; }
  .distribution-content > :first-child { width: min(100%, 265px); margin-inline: auto; }
  .ranking { margin: 0; }
}
</style>
