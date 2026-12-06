import { createRouter, createWebHistory } from 'vue-router'
import { api, session } from './lib/api'

export const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: '/login', name: 'login', component: () => import('./views/LoginView.vue'), meta: { public: true } },
    { path: '/', name: 'overview', component: () => import('./views/OverviewView.vue'), meta: { title: 'Overview' } },
    { path: '/alerts', name: 'alerts', component: () => import('./views/AlertsView.vue'), meta: { title: 'Alerts' } },
    { path: '/alerts/:id', name: 'alert', component: () => import('./views/AlertsView.vue'), meta: { title: 'Alerts' } },
    { path: '/decisions', name: 'decisions', component: () => import('./views/DecisionsView.vue'), meta: { title: 'Decisions' } },
    { path: '/waf', name: 'waf', component: () => import('./views/WafView.vue'), meta: { title: 'WAF' } },
    { path: '/allowlists', name: 'allowlists', component: () => import('./views/AllowlistsView.vue'), meta: { title: 'Allowlists' } },
    { path: '/:pathMatch(.*)*', redirect: '/' },
  ],
})

router.beforeEach(async (to) => {
  if (!session.checked) {
    try {
      session.user = (await api.me()).user
    } catch {
      session.user = ''
    }
    session.checked = true
  }
  if (!to.meta.public && !session.user) return { name: 'login', query: to.fullPath !== '/' ? { next: to.fullPath } : {} }
  if (to.name === 'login' && session.user) return { name: 'overview' }
})

router.afterEach((to) => {
  document.title = to.meta.title ? `${to.meta.title} · Rempart` : 'Rempart · CrowdSec'
})

window.addEventListener('rempart:logout', () => {
  if (router.currentRoute.value.name !== 'login') router.push({ name: 'login' })
})
