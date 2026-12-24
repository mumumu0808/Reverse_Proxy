// 后端提示固定为中文；英文界面在此按模板译成英文。对照表只在使用英文时加载，
// 完整性由 internal/api/messages_test.go 检查。没有对照的内容保持原样。
import { shallowRef } from 'vue'

const HAN = /\p{Script=Han}/u
const dictionary = shallowRef(null)
let active = false,
  loading

export function compileMessages(messages) {
  const exact = new Map(),
    patterns = []
  for (const [source, english] of Object.entries(messages)) {
    if (!source.includes('{}')) {
      exact.set(source, english)
      continue
    }
    const parts = source.split('{}')
    patterns.push({
      size: parts.join('').length,
      regex: new RegExp(`^${parts.map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('(.*?)')}$`, 's'),
      english
    })
  }
  // 固定文字越多的模板越具体，优先匹配。
  patterns.sort((a, b) => b.size - a.size)
  return { exact, patterns }
}

export function translateMessage(compiled, message, depth = 0) {
  if (typeof message !== 'string' || !HAN.test(message) || depth > 6) return message
  const known = compiled.exact.get(message)
  if (known) return known
  for (const { regex, english } of compiled.patterns) {
    const match = message.match(regex)
    if (!match) continue
    let index = 1
    return english.replace(/\{\}/g, () => translateMessage(compiled, match[index++], depth + 1))
  }
  const cut = message.lastIndexOf('；')
  if (cut > 0) {
    const tail = message.slice(cut)
    const translatedTail =
      compiled.exact.get(tail) || `; ${translateMessage(compiled, message.slice(cut + 1), depth + 1)}`
    return translateMessage(compiled, message.slice(0, cut), depth + 1) + translatedTail
  }
  return message
}

// 切换语言时调用；返回的 Promise 在对照表可用后完成。
export function useServerLanguage(lang) {
  active = lang === 'en-US'
  if (!active) {
    dictionary.value = null
    return Promise.resolve()
  }
  loading ??= import('./server-messages.en.json').then((module) => compileMessages(module.default))
  return loading.then(
    (compiled) => {
      if (active) dictionary.value = compiled
    },
    () => {
      loading = undefined
    }
  )
}

export function serverText(message) {
  return dictionary.value ? translateMessage(dictionary.value, message) : message
}
