const probeView = { config: null, groups: [], round: '', page: 1 }
const probeLabels = {
  overload: '过载/流错误隔离', pass: '通过', confirmed_incorrect: '确认降智', mixed: '复测混合', unknown: '未知', skipped: '跳过',
  pending: '等待/检测中', not_tested: '未完成（下轮重新评估）', running: '检测中', completed: '已完成',
  failed: '失败', interrupted: '已中断', moved: '已移至降智', restored: '已恢复', uncertain: '写入未确认',
  retesting: '复测中', free: '已确认 Free', moved_free: '已移至 Free', plan_lookup_failed: '实时套餐查询失败', error: '上游流内错误', incorrect: '错答', none: '无需通知', sent: '已发送',
  plan_filtered: '套餐不在检测范围', plan_unknown: '套餐未知', account_unavailable: '账号不可调度',
  account_expired: '账号到期', rate_limited: '限流中', account_cooling: '冷却中', group_changed: '来源组已变化',
  recovery_busy_or_unknown: '恢复中或恢复状态未知，本轮跳过', recovery_status_unavailable: '恢复状态读取失败',
  isolation_cooling: '隔离冷却中，结束后再检测', movement_read_failed: '迁移记录读取失败', busy: '账号忙碌', unsupported_account: '账号类型不支持', account_changed: '账号配置已变化',
}
function probeLabel(value) { return probeLabels[value] || value || '' }
function probeNode(tag, text) { const node = document.createElement(tag); node.textContent = text; return node }
function probeGroupChoices(config) {
  const sources = document.querySelector('#probe-sources')
  const destination = document.querySelector('#probe-degraded')
  sources.replaceChildren(); destination.replaceChildren(new Option('请选择降智组', ''))
  const groups = probeView.groups.length ? probeView.groups : [...new Set([...(config.source_groups || []), config.degraded_group, config.account_policy?.list_group, config.account_policy?.default_group, config.account_policy?.free_group].filter(Boolean))].map(id => ({ id, name: `分组 #${id}` }))
  for (const group of groups) {
    const label = `${group.name} (#${group.id})`
    sources.add(new Option(label, group.id, false, (config.source_groups || []).includes(group.id)))
    destination.add(new Option(label, group.id, false, config.degraded_group === group.id))
  }
  for (const [id, key] of [['list-group', 'list_group'], ['default-group', 'default_group'], ['free-group', 'free_group']]) {
    const select = document.querySelector(`#probe-${id}`)
    select.replaceChildren(new Option('请选择分组', ''))
    for (const group of groups) select.add(new Option(`${group.name} (#${group.id})`, group.id, false, config.account_policy?.[key] === group.id))
  }

}
async function loadProbeSettings() {
  const data = await request('/api/admin/account-probes')
  const c = data.config; probeView.config = c
  const values = { cron: c.cron_expression, model: c.model, effort: c.reasoning_effort, concurrency: c.concurrency, retain: c.retain_days, 'restore-passes': c.restore_passes, plans: (c.plans || []).join(',') }
  for (const [key, value] of Object.entries(values)) document.querySelector(`#probe-${key}`).value = value
  const checks = { enabled: c.enabled, migrate: c.auto_migrate, 'test-degraded': c.test_degraded, restore: c.auto_restore, 'notify-all': c.notify_all }
  for (const [key, value] of Object.entries(checks)) document.querySelector(`#probe-${key}`).checked = value
  document.querySelector('#probe-plan-mode').value = !c.plans?.length ? 'all' : c.plans.length === 1 && c.plans[0] === 'business' ? 'business' : 'custom'
  document.querySelector('#probe-legacy-restore').checked = Boolean(c.account_policy?.legacy_restore)
  document.querySelector('#probe-auto-free').checked = Boolean(c.account_policy?.auto_free)
  document.querySelector('#probe-emails').value = (c.account_policy?.emails || []).join('\n')
  const watchdog = c.watchdog || {}
  for (const [key, value] of Object.entries({ interval: watchdog.interval_minutes ?? 5, window: watchdog.window_minutes ?? 30, exceeds: (watchdog.exceeds ?? 3) + 1, cooldown: watchdog.cooldown_minutes ?? 30, reminder: watchdog.reminder_minutes ?? 60, team: watchdog.team_minimum ?? 15, 'zero-team': watchdog.zero_team_minimum ?? 15 })) document.querySelector(`#watchdog-${key}`).value = value
  for (const [key, value] of Object.entries({ enabled: watchdog.enabled, 'low-enabled': watchdog.low_enabled, 'candy-overload': watchdog.candy_overload ?? true, 'candy-stream': watchdog.candy_stream_error })) document.querySelector(`#watchdog-${key}`).checked = Boolean(value)
  probeGroupChoices(c); renderProbeStatus(data)
  if (!probeView.groups.length) {
    try {
      const groups = await request('/api/admin/account-probes/groups')
      const current = probeSelectedGroups()
      probeView.groups = groups.groups; probeGroupChoices(current)
    } catch (error) { document.querySelector('#probe-feedback').textContent = `分组名称读取失败：${error.message}` }
  }
}
async function loadProbeStatus() {
  const data = await request('/api/admin/account-probes'); renderProbeStatus(data)
}
function renderProbeStatus(data) {
  const monitor = data.watchdog_status || {}
  document.querySelector('#watchdog-status').textContent = `监控最近尝试 ${formatDate(monitor.last_attempt)} · 最近成功 ${formatDate(monitor.last_success)} · Bark ${probeLabel(monitor.notification) || '暂无'}${monitor.last_error ? ` · ${monitor.last_error}` : ''}${monitor.last_message ? ` · 最近通知：${monitor.last_message}` : ''}`
  document.querySelector('#probe-status').textContent = `${data.active ? `运行中 ${data.active}` : '当前空闲'} · 下次 ${formatDate(data.config.next_run_at)} · 恢复服务${data.recovery_configured ? '已配置' : '未配置'}${data.config.last_skipped_at?.startsWith('0001') ? '' : ` · 上轮未结束跳过 ${formatDate(data.config.last_skipped_at)}`}`
  document.querySelector('#probe-run').disabled = Boolean(data.active)
  document.querySelector('#probe-stop').disabled = !data.active
  const list = document.querySelector('#probe-rounds'); list.replaceChildren()
  for (const round of data.rounds || []) {
    const item = probeNode('article', ''); item.className = 'failure-item'
    item.append(probeNode('strong', `${formatDate(round.started_at)} · ${probeLabel(round.state)} · ${round.completed}/${round.total}`))
    item.append(probeNode('p', Object.entries(round.counts || {}).map(([key, count]) => `${probeLabel(key)} ${count}`).join(' · ')))
    if (round.message) item.append(probeNode('p', round.message))
    item.append(probeNode('small', `Bark：${probeLabel(round.notification)}`))
    const end = !round.finished_at || round.finished_at.startsWith('0001') ? Date.now() : Date.parse(round.finished_at)
    const seconds = Math.max(0, Math.floor((end - Date.parse(round.started_at)) / 1000))
    const timingScope = round.checks_finished_at ? '含复检与通知' : '历史记录不含末尾复检与通知'
    item.append(probeNode('p', `总耗时 ${Math.floor(seconds / 60)}分${seconds % 60}秒（${timingScope}）`))
    const button = probeNode('button', '查看账号与原始回答'); button.type = 'button'; button.className = 'button secondary'
    button.addEventListener('click', () => showProbeRound(round.id, 1).catch(error => toast(error.message)))
    item.append(button); list.append(item)
  }
}
async function showProbeRound(id, page) {
  const data = await request(`/api/admin/account-probes/rounds/${encodeURIComponent(id)}?page=${page}`)
  probeView.round = id; probeView.page = page
  const panel = document.querySelector('#probe-details'); panel.hidden = false; panel.replaceChildren()
  panel.append(probeNode('h3', `${formatDate(data.round.started_at)} · 第 ${page} 页`))
  for (const record of data.items) {
    const item = probeNode('details', ''); item.className = 'failure-item'
    item.append(probeNode('summary', `${record.name || '账号'} #${record.account_id} · ${record.plan || '套餐未知'} · ${probeLabel(record.outcome)} · ${probeLabel(record.action)}`))
    item.append(probeNode('p', `${probeLabel(record.reason)} ${record.action_message || ''}${record.notification ? ` · Bark：${probeLabel(record.notification)}` : ''}`))
    for (const [index, attempt] of (record.attempts || []).entries()) {
      item.append(probeNode('p', `第 ${index + 1} 次 · ${probeLabel(attempt.grade)} · ${attempt.complete ? '完整' : '不完整'} · ${attempt.duration_ms / 1000}s · 输出 token ${attempt.usage?.output_tokens ?? '未知'} · ${attempt.category || ''} · HTTP ${attempt.http_status || '未知'} / 上游 ${attempt.upstream_status || '未知'}`))
      const answer = probeNode('pre', attempt.answer || '未取得答案'); answer.style.whiteSpace = 'pre-wrap'; answer.style.maxHeight = '240px'; answer.style.overflow = 'auto'; item.append(answer)
    }
    panel.append(item)
  }
  for (const [label, target, disabled] of [['上一页', page - 1, page <= 1], ['下一页', page + 1, page * 50 >= data.round.total]]) {
    const button = probeNode('button', label); button.type = 'button'; button.className = 'button secondary'; button.disabled = disabled
    button.addEventListener('click', () => showProbeRound(id, target).catch(error => toast(error.message))); panel.append(button)
  }
}
document.querySelector('#probe-form').addEventListener('submit', async event => {
  event.preventDefault()
  const mode = document.querySelector('#probe-plan-mode').value
  const value = id => document.querySelector(`#probe-${id}`).value
  const checked = id => document.querySelector(`#probe-${id}`).checked
  try {
    await request('/api/admin/account-probes', { method: 'PUT', body: JSON.stringify({
      watchdog: {
        enabled: document.querySelector('#watchdog-enabled').checked, low_enabled: document.querySelector('#watchdog-low-enabled').checked,
        interval_minutes: Number(document.querySelector('#watchdog-interval').value), window_minutes: Number(document.querySelector('#watchdog-window').value), exceeds: Number(document.querySelector('#watchdog-exceeds').value) - 1,
        cooldown_minutes: Number(document.querySelector('#watchdog-cooldown').value), reminder_minutes: Number(document.querySelector('#watchdog-reminder').value), team_minimum: Number(document.querySelector('#watchdog-team').value), zero_team_minimum: Number(document.querySelector('#watchdog-zero-team').value),
        candy_overload: document.querySelector('#watchdog-candy-overload').checked, candy_stream_error: document.querySelector('#watchdog-candy-stream').checked,
      },
      account_policy: { legacy_restore: checked('legacy-restore'), list_group: Number(value('list-group')), default_group: Number(value('default-group')), emails: value('emails').split(/[\s,，;；]+/).filter(Boolean), auto_free: checked('auto-free'), free_group: Number(value('free-group')) },
      enabled: checked('enabled'), auto_migrate: checked('migrate'), test_degraded: checked('test-degraded'), auto_restore: checked('restore'), restore_passes: Number(value('restore-passes')),
      source_groups: [...document.querySelector('#probe-sources').selectedOptions].map(option => Number(option.value)), degraded_group: Number(value('degraded')),
      plans: mode === 'all' ? [] : mode === 'business' ? ['business'] : value('plans').split(/[,，]/).map(x => x.trim()).filter(Boolean),
      cron_expression: value('cron'), model: value('model'), reasoning_effort: value('effort'), concurrency: Number(value('concurrency')), retain_days: Number(value('retain')), notify_all: checked('notify-all'),
      recovery_url: value('recovery-url'), recovery_user: value('recovery-user'), recovery_password: value('recovery-password'), admin_token: value('admin-token'),
    }) })
    for (const id of ['recovery-url', 'recovery-user', 'recovery-password', 'admin-token']) document.querySelector(`#probe-${id}`).value = ''
    await loadProbeSettings(); toast('账号检测设置已保存')
  } catch (error) { document.querySelector('#probe-feedback').textContent = error.message }
})
document.querySelector('#probe-test').addEventListener('click', async () => {
  const button = document.querySelector('#probe-test'); button.disabled = true
  try {
    const data = await request('/api/admin/account-probes/test', { method: 'POST', body: '{}' })
    const c = probeSelectedGroups()
    probeView.groups = data.groups
    if (!c.source_groups.length) c.source_groups = data.groups.filter(g => ['team', '0刀team'].includes(g.name)).map(g => g.id)
    if (!c.degraded_group) c.degraded_group = data.groups.find(g => g.name === '降智')?.id
    probeGroupChoices(c); document.querySelector('#probe-feedback').textContent = data.message
  } catch (error) { document.querySelector('#probe-feedback').textContent = error.message } finally { button.disabled = false }
})
for (const action of ['run', 'stop']) document.querySelector(`#probe-${action}`).addEventListener('click', async () => {
  if (action === 'run' && !confirm('按已保存配置检测全部所选账号；若已启用自动移组/恢复，会执行分组修改。继续？')) return
  try { await request(`/api/admin/account-probes/${action}`, { method: 'POST', body: '{}' }); await loadProbeStatus() } catch (error) { toast(error.message) }
})
document.querySelector('#probe-refresh').addEventListener('click', async () => {
  try { await loadProbeStatus(); if (probeView.round) await showProbeRound(probeView.round, probeView.page); startAutoRefresh() } catch (error) { toast(error.message) }
})

document.querySelector('#probe-single').addEventListener('click', async () => {
  const accountID = Number(document.querySelector('#probe-single-id').value)
  if (!Number.isSafeInteger(accountID) || accountID <= 0) return toast('请填写有效账号 ID')
  if (!confirm('按已保存策略检测此账号，启用的自动移组/恢复同样生效。继续？')) return
  try { await request('/api/admin/account-probes/run', { method: 'POST', body: JSON.stringify({ account_id: accountID }) }); await loadProbeStatus() } catch (error) { toast(error.message) }
})

function probeSelectedGroups() {
  return { source_groups: [...document.querySelector('#probe-sources').selectedOptions].map(x => Number(x.value)), degraded_group: Number(document.querySelector('#probe-degraded').value), account_policy: { list_group: Number(document.querySelector('#probe-list-group').value), default_group: Number(document.querySelector('#probe-default-group').value), free_group: Number(document.querySelector('#probe-free-group').value) } }
}
