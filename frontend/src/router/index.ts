import { createRouter, createWebHistory } from 'vue-router'

import AppLayout from '@/layouts/AppLayout.vue'

declare module 'vue-router' {
  interface RouteMeta {
    title: string
    subtitle?: string
  }
}

const router = createRouter({
  history: createWebHistory(import.meta.env.BASE_URL),
  routes: [
    {
      path: '/',
      component: AppLayout,
      children: [
        {
          path: '',
          name: 'dashboard',
          component: () => import('@/views/DashboardView.vue'),
          meta: {
            title: '安全态势总览',
            subtitle: '平台运行状态与数据库实时统计',
          },
        },
        {
          path: 'events',
          name: 'events',
          component: () => import('@/views/EventsView.vue'),
          meta: {
            title: '安全事件',
            subtitle: '统一安全事件查询与分页浏览',
          },
        },
        {
          path: 'engines',
          name: 'engines',
          component: () => import('@/views/EnginesView.vue'),
          meta: {
            title: '检测引擎',
            subtitle: 'Suricata / Zeek / Coraza 独立运行状态',
          },
        },
        {
          path: 'tasks',
          name: 'tasks',
          component: () => import('@/views/TasksView.vue'),
          meta: {
            title: '检测任务',
            subtitle: '离线 PCAP 与明文 HTTP 的实际检测任务',
          },
        },
        {
          path: 'policies',
          name: 'policies',
          component: () => import('@/views/PoliciesView.vue'),
          meta: {
            title: '响应策略',
            subtitle: 'Zeek 联动策略、Suricata 动态数据集封禁与执行审计',
          },
        },
        {
          path: 'analysis',
          name: 'analysis',
          component: () => import('@/views/AnalysisWorkbench.vue'),
          meta: { title: '研判工作台', subtitle: '会话证据、策略决定与实际处置' },
        },
      ],
    },
    {
      path: '/:pathMatch(.*)*',
      name: 'not-found',
      component: () => import('@/views/NotFoundView.vue'),
      meta: { title: '页面不存在' },
    },
  ],
  scrollBehavior: () => ({ top: 0 }),
})

router.afterEach((to) => {
  document.title = `${to.meta.title ?? '安全运营台'} · LLM-Intelligent-Firewall`
})

export default router
