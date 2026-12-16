<template>
  <div class="traffic-page page-stack" v-loading="loading">
    <el-alert v-if="error" :title="error" type="warning" :closable="false" show-icon />

    <div class="flow-summary">
      <article v-for="item in summary" :key="item.label" class="panel flow-stat">
        <span class="flow-stat-icon" :class="item.tone"><el-icon><component :is="item.icon" /></el-icon></span>
        <div>
          <span>{{ item.label }}</span>
          <strong>{{ item.value }}</strong>
        </div>
      </article>
    </div>

    <div class="flow-grid">
      <section class="panel">
        <div class="panel-heading"><div><h3>事件类型分布</h3><p>按归一化事件类型统计</p></div></div>
        <ul class="flow-ranking">
          <li v-for="item in typeRows" :key="item.key">
            <span class="flow-name">{{ eventName(item.key) }}</span>
            <strong>{{ item.count }}</strong>
            <span class="flow-bar"><i :style="{ width: item.percent + '%' }" /></span>
          </li>
        </ul>
      </section>

      <section class="panel">
        <div class="panel-heading"><div><h3>来源引擎分布</h3><p>Suricata / Zeek / Coraza 统一事件</p></div></div>
        <ul class="flow-ranking">
          <li v-for="item in sourceRows" :key="item.key">
            <span class="flow-name">{{ sourceName(item.key) }}</span>
            <strong>{{ item.count }}</strong>
            <span class="flow-bar"><i :style="{ width: item.percent + '%' }" /></span>
          </li>
        </ul>
      </section>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import type { Component } from 'vue'
import { DataLine, WarningFilled, CircleCheck, QuestionFilled } from '@element-plus/icons-vue'
import { getApiErrorMessage } from '@/api/client'
import { getOverview } from '@/api/stats'
import type { OverviewStats } from '@/api/types'
import { eventName, sourceName } from './eventPresentation'

const stats = ref<OverviewStats | null>(null)
const loading = ref(true)
const error = ref('')

const typeRows = computed(() => {
  const entries = Object.entries(stats.value?.by_event_type ?? {}).sort((left, right) => right[1] - left[1])
  const max = Math.max(1, ...entries.map(([, value]) => value))
  return entries.map(([key, count]) => ({ key, count, percent: (count / max) * 100 }))
})
const sourceRows = computed(() => {
  const entries = Object.entries(stats.value?.by_source ?? {}).sort((left, right) => right[1] - left[1])
  const max = Math.max(1, ...entries.map(([, value]) => value))
  return entries.map(([key, count]) => ({ key, count, percent: (count / max) * 100 }))
})
const summary = computed<Array<{ label: string; value: number; tone: string; icon: Component }>>(() => [
  { label: '入库事件', value: stats.value?.total_events ?? 0, tone: 'teal', icon: DataLine },
  { label: '攻击事件', value: stats.value?.attack_events ?? 0, tone: 'rose', icon: WarningFilled },
  { label: '正常事件', value: stats.value?.normal_events ?? 0, tone: 'green', icon: CircleCheck },
  { label: '未知事件', value: stats.value?.unknown_events ?? 0, tone: 'blue', icon: QuestionFilled },
])

async function load() {
  loading.value = true
  error.value = ''
  try {
    stats.value = await getOverview()
  } catch (cause) {
    error.value = getApiErrorMessage(cause)
  } finally {
    loading.value = false
  }
}

onMounted(load)
</script>

<style scoped>
.flow-summary { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 18px; }
.flow-stat { display: flex; align-items: center; gap: 14px; padding: 21px 22px; }
.flow-stat-icon { display: grid; width: 46px; height: 46px; place-items: center; border-radius: 14px; font-size: 22px; }
.flow-stat-icon.teal { color: #0e9f9c; background: #e5faf6; }
.flow-stat-icon.rose { color: #e85965; background: #fff0f1; }
.flow-stat-icon.green { color: #20ae80; background: #e9fbf3; }
.flow-stat-icon.blue { color: #5579c6; background: #edf2ff; }
.flow-stat div { display: flex; flex-direction: column; gap: 3px; }
.flow-stat span { color: #7d8fa3; font-size: 12px; }
.flow-stat strong { color: #1c3854; font-size: 27px; line-height: 1.1; letter-spacing: -.03em; }
.flow-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 18px; }
.flow-ranking { display: grid; gap: 17px; margin: 0; padding: 0; list-style: none; }
.flow-ranking li { display: grid; grid-template-columns: minmax(0, 1fr) 64px; align-items: center; gap: 10px 16px; }
.flow-name { color: #566d84; font-size: 12.5px; }
.flow-ranking strong { color: #2b445f; font-size: 13px; text-align: right; font-variant-numeric: tabular-nums; }
.flow-bar { grid-column: 1 / -1; height: 6px; overflow: hidden; border-radius: 6px; background: #eef4fa; }
.flow-bar i { display: block; height: 100%; border-radius: inherit; background: linear-gradient(90deg, #25c9bf, #58d9cc); }
@media (max-width: 1100px) {
  .flow-summary { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .flow-grid { grid-template-columns: minmax(0, 1fr); }
}
@media (max-width: 640px) {
  .flow-summary { grid-template-columns: minmax(0, 1fr); gap: 12px; }
}
</style>
