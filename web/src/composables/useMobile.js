import { onMounted, onUnmounted, ref } from 'vue'

export function useMobile(maxWidth = 768) {
  const isMobile = ref(window.innerWidth < maxWidth)
  const update = () => {
    isMobile.value = window.innerWidth < maxWidth
  }
  onMounted(() => window.addEventListener('resize', update))
  onUnmounted(() => window.removeEventListener('resize', update))
  return isMobile
}
