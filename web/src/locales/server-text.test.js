import { afterEach, expect, it } from 'vitest'
import messages from './server-messages.en.json'
import { compileMessages, serverText, translateMessage, useServerLanguage } from './server-text'

afterEach(() => useServerLanguage('zh-CN'))
const compiled = compileMessages(messages)
const translate = (text) => translateMessage(compiled, text)

it('keeps every variable in the English text', () => {
  const count = (text) => text.split('{}').length
  for (const [source, english] of Object.entries(messages)) {
    expect(count(english), source).toBe(count(source))
    expect(english, source).not.toMatch(/\p{Script=Han}/u)
  }
})

it('translates plain, nested and joined messages', () => {
  expect(translate('站点不存在')).toBe('The site does not exist')
  expect(translate('监听地址无效: 端口必须在 1 到 65535 之间')).toBe(
    'Invalid listen address: the port must be between 1 and 65535'
  )
  expect(translate('安装失败: 更新包已过期；回滚失败: $1 & x')).toBe(
    'The install failed: The update package has expired; the rollback failed: $1 & x'
  )
  expect(translate('服务重启失败: x；部分附带文件未能还原，建议重新运行 .run 安装包')).toContain(
    'some bundled files could not be restored'
  )
})

it('leaves names and unknown text unchanged', () => {
  expect(translate('该证书正被站点「家庭」使用，无法删除')).toBe(
    'The certificate is in use by site "家庭" and cannot be deleted'
  )
  expect(translate('没有对照的内容')).toBe('没有对照的内容')
  expect(translate('bind: address already in use')).toBe('bind: address already in use')
  expect(translate(undefined)).toBe(undefined)
})

it('is active only for the English interface', async () => {
  expect(serverText('站点不存在')).toBe('站点不存在')
  await useServerLanguage('en-US')
  expect(serverText('站点不存在')).toBe('The site does not exist')
  await useServerLanguage('zh-CN')
  expect(serverText('站点不存在')).toBe('站点不存在')
})
