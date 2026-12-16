<template>
  <div class="app-shell">
    <aside class="sidebar" :class="{ collapsed }">
      <router-link to="/" class="brand" aria-label="LLM Firewall 首页" title="LLM Firewall">
        <img :src="logo" alt="" class="brand-logo" />
        <div class="brand-text">
          <span class="brand-name">LLM Firewall</span>
        </div>
      </router-link>

      <nav class="nav" aria-label="安全运营">
        <router-link to="/" class="nav-item" aria-label="态势总览" title="态势总览">
          <el-icon><Odometer /></el-icon>
          <span>态势总览</span>
        </router-link>
        <router-link to="/events" class="nav-item" aria-label="安全事件" title="安全事件">
          <el-icon><List /></el-icon>
          <span>安全事件</span>
        </router-link>
        <router-link to="/analysis" class="nav-item" aria-label="AI 研判中心" title="AI 研判中心">
          <el-icon><ChatLineSquare /></el-icon>
          <span>AI 研判中心</span>
          <em class="nav-beta">Beta</em>
        </router-link>
        <router-link to="/traffic" class="nav-item" aria-label="流量分析" title="流量分析">
          <el-icon><DataAnalysis /></el-icon>
          <span>流量分析</span>
        </router-link>

        <div class="nav-divider" aria-hidden="true" />

        <router-link to="/engines" class="nav-item" aria-label="检测引擎" title="检测引擎">
          <el-icon><Cpu /></el-icon>
          <span>检测引擎</span>
        </router-link>
        <router-link to="/tasks" class="nav-item" aria-label="检测任务" title="检测任务">
          <el-icon><Tickets /></el-icon>
          <span>检测任务</span>
        </router-link>
        <router-link to="/policies" class="nav-item" aria-label="响应策略" title="响应策略">
          <el-icon><SwitchButton /></el-icon>
          <span>响应策略</span>
        </router-link>
        <router-link to="/executions" class="nav-item" aria-label="策略执行记录" title="策略执行记录">
          <el-icon><Operation /></el-icon>
          <span>策略执行记录</span>
        </router-link>
      </nav>

      <div class="sidebar-bottom">
        <router-link to="/settings" class="nav-item" aria-label="系统设置" title="系统设置">
          <el-icon><Setting /></el-icon>
          <span>系统设置</span>
        </router-link>
        <button type="button" class="nav-item collapse-toggle" :aria-label="collapsed ? '展开侧边栏' : '收起侧边栏'"
          :title="collapsed ? '展开侧边栏' : '收起侧边栏'" @click="toggleSidebar">
          <el-icon><component :is="collapsed ? Expand : Fold" /></el-icon>
          <span>{{ collapsed ? '展开侧边栏' : '收起侧边栏' }}</span>
        </button>
      </div>
    </aside>

    <div class="main-area">
      <header class="topbar">
        <div class="topbar-title">
          <h1>{{ pageTitle }}</h1>
          <p>{{ pageSubtitle }}</p>
        </div>
        <div class="topbar-meta">
          <span class="system-pill">
            <i class="status-dot" :class="{ 'is-online': systemOnline, 'is-offline': systemChecked && !systemOnline }" />
            {{ systemText }}
          </span>
          <span class="topbar-separator" aria-hidden="true" />
          <span class="topbar-updated">
            <el-icon><Calendar /></el-icon>
            最近更新 {{ lastUpdatedText }}
          </span>
          <el-select v-if="route.name === 'dashboard'" :model-value="dashboardWindow" class="window-select"
            aria-label="统计时间范围" @change="selectWindow">
            <el-option label="最近 24 小时" value="24h" />
            <el-option label="最近 7 天" value="7d" />
            <el-option label="最近 30 天" value="30d" />
          </el-select>
          <span class="topbar-avatar" aria-hidden="true"><el-icon><User /></el-icon></span>
        </div>
      </header>

      <main class="content">
        <router-view />
      </main>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useRoute } from 'vue-router'
import {
  Calendar,
  ChatLineSquare,
  Cpu,
  DataAnalysis,
  Expand,
  Fold,
  List,
  Odometer,
  Operation,
  Setting,
  SwitchButton,
  Tickets,
  User,
} from '@element-plus/icons-vue'
import { getHealth, getReady } from '@/api/health'
import type { HealthResponse, ReadyResponse, ThreatWindow } from '@/api/types'
import { dashboardUpdatedAt, dashboardWindow } from '@/composables/dashboardState'
import logo from '@/assets/logo.svg'

const route = useRoute()
const pageTitle = computed(() => route.meta.title ?? '安全运营台')
const pageSubtitle = computed(() => route.meta.subtitle ?? 'LLM 增强型智能威胁检测与响应平台')
const health = ref<HealthResponse | null>(null)
const ready = ref<ReadyResponse | null>(null)
const systemChecked = ref(false)
const systemOnline = computed(() => health.value?.status === 'ok' && ready.value?.status === 'ready')
const systemText = computed(() => {
  if (!systemChecked.value) return '检查中'
  return systemOnline.value ? '系统运行正常' : '系统运行异常'
})
const lastUpdatedText = computed(() => formatTimestamp(dashboardUpdatedAt.value ?? health.value?.timestamp ?? new Date().toISOString()))
const collapsed = ref(false)
let statusTimer: number | undefined

function formatTimestamp(value: string) {
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return '—'
  const pad = (number: number) => String(number).padStart(2, '0')
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} `
    + `${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`
}

async function checkSystem() {
  const [healthResult, readyResult] = await Promise.allSettled([getHealth(), getReady()])
  health.value = healthResult.status === 'fulfilled' ? healthResult.value : null
  ready.value = readyResult.status === 'fulfilled' ? readyResult.value : null
  systemChecked.value = true
}

function toggleSidebar() {
  collapsed.value = !collapsed.value
  localStorage.setItem('llm-firewall-sidebar', collapsed.value ? '1' : '0')
}

function selectWindow(value: string | number | boolean | undefined) {
  if (typeof value !== 'string' || !['24h', '7d', '30d'].includes(value)) return
  dashboardWindow.value = value as ThreatWindow
}

onMounted(() => {
  collapsed.value = localStorage.getItem('llm-firewall-sidebar') === '1'
  void checkSystem()
  statusTimer = window.setInterval(checkSystem, 60000)
})

onBeforeUnmount(() => {
  if (statusTimer) window.clearInterval(statusTimer)
})
</script>
