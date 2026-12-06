import { ref, watch } from 'vue'

export type Theme = 'light' | 'dark'

const KEY = 'rempart.theme'
const saved = localStorage.getItem(KEY)
export const theme = ref<Theme>(saved === 'dark' || saved === 'light' ? saved : 'light')

function apply(t: Theme) {
  document.documentElement.dataset.theme = t
}
apply(theme.value)
watch(theme, (t) => {
  localStorage.setItem(KEY, t)
  apply(t)
})

export const toggleTheme = () => (theme.value = theme.value === 'dark' ? 'light' : 'dark')
