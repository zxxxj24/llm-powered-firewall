<template>
  <svg class="security-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor"
    stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <template v-if="name === 'shield-chart'">
      <path d="M12 3 19 6v5c0 4.5-2.8 7.8-7 9-4.2-1.2-7-4.5-7-9V6l7-3Z" />
      <path d="M9 16v-3M12 16V9M15 16v-5" />
    </template>
    <template v-else-if="name === 'warning'">
      <path d="M10.3 4.2 2.6 17.5a2 2 0 0 0 1.7 3h15.4a2 2 0 0 0 1.7-3L13.7 4.2a2 2 0 0 0-3.4 0Z" />
      <path d="M12 9v4M12 16.6h.01" />
    </template>
    <template v-else-if="name === 'brain'">
      <path d="M9.6 4.3A2.5 2.5 0 0 0 7 6.8v.4a3.5 3.5 0 0 0-2 6.2 3 3 0 0 0 1.4 5.1 3 3 0 0 0 5 1.9V4.9a2.5 2.5 0 0 0-1.8-.6Z" />
      <path d="M14.4 4.3A2.5 2.5 0 0 1 17 6.8v.4a3.5 3.5 0 0 1 2 6.2 3 3 0 0 1-1.4 5.1 3 3 0 0 1-5 1.9V4.9a2.5 2.5 0 0 1 1.8-.6Z" />
      <path d="M9.6 8.5C8.1 8.5 7 9.5 7 11s1.1 2.5 2.6 2.5M14.4 8.5c1.5 0 2.6 1 2.6 2.5s-1.1 2.5-2.6 2.5" />
    </template>
    <template v-else-if="name === 'shield-check'">
      <path d="M12 3 19 6v5c0 4.5-2.8 7.8-7 9-4.2-1.2-7-4.5-7-9V6l7-3Z" />
      <path d="m8.7 12 2.1 2.1 4.5-4.5" />
    </template>
    <template v-else-if="name === 'globe'">
      <circle cx="12" cy="12" r="9" />
      <path d="M3 12h18M12 3c2.5 2.5 4 5.6 4 9s-1.5 6.5-4 9c-2.5-2.5-4-5.6-4-9s1.5-6.5 4-9Z" />
    </template>
    <template v-else>
      <path d="M3 12h4l2.4-6 5 12 2.4-6H21" />
    </template>
  </svg>
</template>

<script setup lang="ts">
import type { SecurityIconName } from './securityIcon'
defineProps<{ name: SecurityIconName }>()
</script>

<style scoped>
.security-icon { display: block; width: 1em; height: 1em; }
</style>
