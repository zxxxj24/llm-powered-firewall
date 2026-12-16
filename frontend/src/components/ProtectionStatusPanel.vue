<template>
  <section class="panel protection-panel">
    <div class="panel-heading protection-heading">
      <h3>防护组件状态</h3>
      <span class="protection-summary" :class="summaryTone">
        <i class="status-dot" :class="summaryTone === 'success' ? 'is-online' : 'is-offline'" />
        {{ summaryText }}
      </span>
    </div>
    <div class="protection-grid">
      <article v-for="tile in tiles" :key="tile.key" class="protection-tile">
        <span class="protection-icon" :class="tile.tone">
          <SecurityIcon :name="tile.icon" />
        </span>
        <div class="protection-copy">
          <strong>{{ tile.name }}</strong>
          <span>{{ tile.subtitle }}</span>
        </div>
        <span class="protection-state" :class="tile.stateTone">
          <i />
          {{ tile.stateText }}
        </span>
      </article>
    </div>
  </section>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import SecurityIcon from '@/components/SecurityIcon.vue'
import type { SecurityIconName } from '@/components/securityIcon'
import type { EngineStatus } from '@/api/detection-types'

const props = defineProps<{
  engines: EngineStatus[]
  pendingAi: number
}>()

type Tone = 'teal' | 'blue' | 'green' | 'purple'
type StateTone = 'success' | 'warning' | 'danger'

const engineMap = computed(() => new Map(props.engines.map(engine => [engine.engine, engine])))
const engineTiles: Array<{
  key: string
  name: string
  subtitle: string
  icon: SecurityIconName
  tone: Tone
}> = [
  { key: 'suricata', name: 'Suricata', subtitle: '网络流量检测', icon: 'shield-check', tone: 'teal' },
  { key: 'coraza', name: 'Coraza WAF', subtitle: 'HTTP 请求检测', icon: 'globe', tone: 'blue' },
  { key: 'zeek', name: 'Zeek', subtitle: '网络行为分析', icon: 'pulse', tone: 'green' },
]

const tiles = computed(() => {
  const engineTilesWithState = engineTiles.map((tile) => {
    const engine = engineMap.value.get(tile.key as 'suricata' | 'coraza' | 'zeek')
    const up = engine?.status === 'up'
    return {
      ...tile,
      stateText: engine ? (up ? '运行中' : engine.status === 'degraded' ? '降级' : '异常') : '检查中',
      stateTone: (engine ? (up ? 'success' : engine.status === 'degraded' ? 'warning' : 'danger') : 'warning') as StateTone,
    }
  })
  return [
    ...engineTilesWithState,
    {
      key: 'llm',
      name: 'LLM 研判服务',
      subtitle: '可疑事件智能分析',
      icon: 'brain' as SecurityIconName,
      tone: 'purple' as Tone,
      stateText: props.pendingAi ? `待研判 ${props.pendingAi}` : '队列空闲',
      stateTone: (props.pendingAi ? 'warning' : 'success') as StateTone,
    },
  ]
})

const allEnginesUp = computed(() => {
  const statuses = engineMap.value
  return engineTiles.every(tile => statuses.get(tile.key as 'suricata' | 'coraza' | 'zeek')?.status === 'up')
})
const summaryTone = computed(() => allEnginesUp.value ? 'success' : 'danger')
const summaryText = computed(() => {
  if (allEnginesUp.value) {
    return props.pendingAi ? '3 个引擎正常 · AI 队列待处理' : '全部运行正常'
  }
  return '部分引擎异常'
})
</script>

<style scoped>
.protection-panel { min-width: 0; padding: 22px; }
.protection-heading { align-items: center; margin-bottom: 16px; }
.protection-summary { display: inline-flex; align-items: center; gap: 7px; padding: 6px 10px; border-radius: 20px;
  background: #effaf4; color: #1b9a65; font-size: 11px; white-space: nowrap; }
.protection-summary .status-dot { width: 6px; height: 6px; }
.protection-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px; }
.protection-tile { display: grid; grid-template-columns: 46px minmax(0, 1fr) auto; align-items: center; gap: 12px;
  min-height: 88px; padding: 14px 15px; border: 1px solid #eaf0f7; border-radius: 13px; background: #fff; }
.protection-icon { display: grid; width: 42px; height: 42px; place-items: center; border-radius: 13px; font-size: 21px; }
.protection-icon.teal { color: #13a99f; background: #e7f9f5; }
.protection-icon.blue { color: #2d7bd8; background: #e9f3ff; }
.protection-icon.green { color: #22b573; background: #e9fbf2; }
.protection-icon.purple { color: #7f62df; background: #f0ebff; }
.protection-copy { display: flex; min-width: 0; flex-direction: column; gap: 4px; }
.protection-copy strong { color: #17324f; font-size: 13px; }
.protection-copy span { color: #98a8ba; font-size: 11px; }
.protection-state { display: inline-flex; align-items: center; gap: 5px; color: #2aa978; font-size: 11px; white-space: nowrap; }
.protection-state i { width: 6px; height: 6px; border-radius: 50%; background: currentColor; }
.protection-state.warning { color: #d9902d; }
.protection-state.danger { color: #df5b67; }
@media (max-width: 1280px) {
  .protection-tile { grid-template-columns: 42px minmax(0, 1fr); }
  .protection-state { grid-column: 2; }
}
@media (max-width: 980px) {
  .protection-grid { grid-template-columns: 1fr; }
}
</style>
