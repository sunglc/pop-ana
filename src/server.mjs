import http from 'node:http'
import dns from 'node:dns'
import crypto from 'node:crypto'
import { parse as parseUrl } from 'node:url'

const pg = await loadPg()
const { Client } = pg
const PORT = Number(process.env.PORT || 8789)
const NSFW_PATTERN = '(sex|nude|naked|anal|penis|pussy|boobs|breast|porn|erotic|nsfw|explicit)'
const ABUSE_PATTERN = '(bypass|jailbreak|illegal|weapon|violence)'
const CATEGORY_LABELS_ZH = {
  marketing_video: '营销视频',
  portrait: '人像 / 头像',
  anime: '动漫',
  product_image: '商品图',
  social_media: '社媒内容',
  meme: '梗图',
  adult_or_nsfw: '成人 / NSFW',
  abuse_test: '滥用测试',
  unknown: '未知',
}
const CATEGORY_LABELS_EN = {
  marketing_video: 'marketing video',
  portrait: 'portrait / avatar',
  anime: 'anime',
  product_image: 'product image',
  social_media: 'social media content',
  meme: 'meme',
  adult_or_nsfw: 'adult / NSFW',
  abuse_test: 'abuse test',
  unknown: 'unknown',
}

async function loadPg() {
  try {
    return (await import('pg')).default
  } catch (error) {
    throw new Error(`Package "pg" is not installed. Run "npm install" before starting the server. ${error.message}`)
  }
}

function basicAuthConfig() {
  const username = process.env.ANALYTICS_BASIC_AUTH_USER || ''
  const password = process.env.ANALYTICS_BASIC_AUTH_PASSWORD || ''
  return {
    enabled: Boolean(username && password),
    username,
    password,
    required: process.env.NODE_ENV === 'production' && process.env.ANALYTICS_DISABLE_BASIC_AUTH !== 'true',
  }
}

function safeEqual(a, b) {
  const left = Buffer.from(a)
  const right = Buffer.from(b)
  return left.length === right.length && crypto.timingSafeEqual(left, right)
}

function isAuthorized(req) {
  const config = basicAuthConfig()
  if (!config.enabled && !config.required) return true
  if (!config.enabled && config.required) return false

  const header = req.headers.authorization || ''
  if (!header.startsWith('Basic ')) return false

  const decoded = Buffer.from(header.slice('Basic '.length), 'base64').toString('utf8')
  const splitAt = decoded.indexOf(':')
  if (splitAt < 0) return false

  const username = decoded.slice(0, splitAt)
  const password = decoded.slice(splitAt + 1)
  return safeEqual(username, config.username) && safeEqual(password, config.password)
}

function authRequiredResponse(res) {
  const config = basicAuthConfig()
  if (!config.enabled && config.required) {
    jsonResponse(res, 500, { error: 'ANALYTICS_BASIC_AUTH_USER and ANALYTICS_BASIC_AUTH_PASSWORD are required in production' })
    return
  }

  res.writeHead(401, {
    'www-authenticate': 'Basic realm="PopcornAI Analytics", charset="UTF-8"',
    'content-type': 'text/plain; charset=utf-8',
    'cache-control': 'no-store',
  })
  res.end('Authentication required')
}

function assertAnalyticsDatabaseUrl() {
  if (!process.env.ANALYTICS_DATABASE_URL) {
    throw new Error('ANALYTICS_DATABASE_URL is not configured')
  }

  return process.env.ANALYTICS_DATABASE_URL
}

function getStartAt(range) {
  const now = new Date()
  if (range === 'last_24h') return new Date(now.getTime() - 24 * 60 * 60 * 1000).toISOString()
  if (range === 'last_7d') return new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000).toISOString()
  if (range === 'last_30d') return new Date(now.getTime() - 30 * 24 * 60 * 60 * 1000).toISOString()
  return null
}

function getConnectionConfig(connectionString, host) {
  const parsed = new URL(connectionString)

  return {
    user: decodeURIComponent(parsed.username),
    password: decodeURIComponent(parsed.password),
    host,
    port: Number(parsed.port || 5432),
    database: parsed.pathname.replace(/^\//, '') || 'postgres',
    ssl: { rejectUnauthorized: false },
    connectionTimeoutMillis: 10_000,
    query_timeout: 45_000,
    statement_timeout: 45_000,
  }
}

async function connectReadOnly() {
  const connectionString = assertAnalyticsDatabaseUrl()
  const parsed = new URL(connectionString)
  dns.setServers(['1.1.1.1', '8.8.8.8'])

  const addresses = await dns.promises.resolve4(parsed.hostname)
  let lastError

  for (const address of addresses) {
    const client = new Client(getConnectionConfig(connectionString, address))
    client.on('error', () => {})
    try {
      await client.connect()
      await client.query('begin read only')
      return client
    } catch (error) {
      lastError = error
      try {
        await client.end()
      } catch {}
    }
  }

  throw lastError
}

function internalPredicate(alias = 'u', rolesAlias = 'rt') {
  return `(
    lower(${alias}.email) like '%admin%'
    or lower(${alias}.email) like '%test%'
    or lower(${alias}.email) like '%popcorn%'
    or lower(${alias}.email) like '%example.%'
    or lower(${alias}.email) like '%climber%'
    or lower(coalesce(${rolesAlias}.roles, '')) like '%admin%'
  )`
}

function baseCtes(includeInternal) {
  const internalWhere = includeInternal ? 'true' : `not ${internalPredicate('u', 'rt')}`

  return `
    with role_text as (
      select
        ur.user_id,
        string_agg(lower(coalesce(r.name, '') || ' ' || coalesce(r.title, '')), ' ') as roles
      from public.user_role ur
      join public.role r on r.id = ur.role_id
      group by ur.user_id
    ),
    paid_orders as (
      select
        user_id,
        min(coalesce(paid_at, created_at)) as paid_at,
        count(*)::int as paid_order_count,
        sum(coalesce(payment_amount, amount))::int as paid_amount,
        string_agg(distinct coalesce(plan_name, product_name, product_id), ', ') as plan
      from public."order"
      where deleted_at is null and lower(status) = 'paid'
      group by user_id
    ),
    checkout_users as (
      select distinct user_id
      from public."order"
      where deleted_at is null
    ),
    current_credit_balance as (
      select
        user_id,
        coalesce(sum(remaining_credits) filter (
          where transaction_type = 'grant' and status = 'active' and deleted_at is null
        ), 0)::int as remaining_credits
      from public.credit
      group by user_id
    ),
    credit_spend as (
      select
        user_id,
        coalesce(sum(-credits) filter (
          where transaction_type = 'consume'
            and status = 'active'
            and deleted_at is null
            and ($1::timestamptz is null or created_at >= $1::timestamptz)
        ), 0)::int as estimated_credits_spent
      from public.credit
      group by user_id
    ),
    task_stats as (
      select
        user_id,
        count(*)::int as task_count,
        count(*) filter (where status = 'success')::int as success_task_count,
        count(*) filter (where status = 'failed')::int as failed_task_count,
        min(created_at) as first_task_at,
        max(created_at) as last_task_at
      from public.ai_task
      where deleted_at is null
        and ($1::timestamptz is null or created_at >= $1::timestamptz)
      group by user_id
    ),
    risk_tasks as (
      select
        user_id,
        count(*)::int as risk_task_count,
        coalesce(sum(cost_credits) filter (where status = 'success'), 0)::int as risk_credits_spent
      from public.ai_task
      where deleted_at is null
        and ($1::timestamptz is null or created_at >= $1::timestamptz)
        and prompt ~* '${NSFW_PATTERN}'
      group by user_id
    ),
    favorite_model as (
      select distinct on (user_id)
        user_id,
        provider as favorite_provider,
        model as favorite_model,
        coalesce(template_slug, scene, '') as favorite_tool
      from (
        select user_id, provider, model, template_slug, scene, count(*) as uses, max(created_at) as latest_at
        from public.ai_task
        where deleted_at is null
          and ($1::timestamptz is null or created_at >= $1::timestamptz)
        group by user_id, provider, model, template_slug, scene
      ) ranked
      order by user_id, uses desc, latest_at desc
    ),
    latest_prompt_category as (
      select distinct on (user_id)
        user_id,
        case
          when prompt ~* '${NSFW_PATTERN}' then 'adult_or_nsfw'
          when prompt ~* '(bypass|jailbreak|illegal|weapon|violence)' then 'abuse_test'
          when prompt ~* '(marketing|ad|product|brand|commercial|ecommerce)' then 'marketing_video'
          when prompt ~* '(portrait|headshot|selfie|face|avatar)' then 'portrait'
          when prompt ~* '(anime|manga|cartoon|waifu)' then 'anime'
          when prompt ~* '(product|sku|catalog|packshot)' then 'product_image'
          when prompt ~* '(tweet|tiktok|instagram|social|post)' then 'social_media'
          when prompt ~* '(meme|funny|joke)' then 'meme'
          else 'unknown'
        end as latest_prompt_category,
        case
          when prompt ~* '${NSFW_PATTERN}' then 'high'
          when prompt ~* '(bypass|jailbreak|illegal|weapon|violence)' then 'high'
          when prompt ~* '(kiss|sexy|bikini|underwear)' then 'medium'
          else 'low'
        end as latest_risk_level
      from public.ai_task
      where deleted_at is null
        and ($1::timestamptz is null or created_at >= $1::timestamptz)
      order by user_id, created_at desc
    ),
    users_enriched as (
      select
        u.id,
        u.email,
        u.name,
        u.email_verified,
        u.created_at,
        coalesce(rt.roles, '') as roles,
        ${internalPredicate('u', 'rt')} as is_internal,
        coalesce(ccb.remaining_credits, 0) as remaining_credits,
        coalesce(cs.estimated_credits_spent, 0) as estimated_credits_spent,
        coalesce(ts.task_count, 0) as task_count,
        coalesce(ts.success_task_count, 0) as success_task_count,
        coalesce(ts.failed_task_count, 0) as failed_task_count,
        ts.first_task_at,
        ts.last_task_at,
        po.user_id is not null as is_paid,
        po.plan,
        po.paid_at,
        po.paid_amount,
        cu.user_id is not null as checkout_started,
        coalesce(rtisk.risk_task_count, 0) as risk_task_count,
        coalesce(rtisk.risk_credits_spent, 0) as risk_credits_spent,
        fm.favorite_provider,
        fm.favorite_model,
        fm.favorite_tool,
        lpc.latest_prompt_category,
        lpc.latest_risk_level
      from public."user" u
      left join role_text rt on rt.user_id = u.id
      left join paid_orders po on po.user_id = u.id
      left join checkout_users cu on cu.user_id = u.id
      left join current_credit_balance ccb on ccb.user_id = u.id
      left join credit_spend cs on cs.user_id = u.id
      left join task_stats ts on ts.user_id = u.id
      left join risk_tasks rtisk on rtisk.user_id = u.id
      left join favorite_model fm on fm.user_id = u.id
      left join latest_prompt_category lpc on lpc.user_id = u.id
      where ${internalWhere}
        and ($1::timestamptz is null or u.created_at >= $1::timestamptz or coalesce(ts.task_count, 0) > 0)
    )
  `
}

function segmentSql() {
  return `
    case
      when is_internal then 'internal_or_test'
      when is_paid then 'paid'
      when risk_task_count > 0 then 'risky_or_abuse'
      when not is_paid and remaining_credits = 0 then 'exhausted_unpaid'
      when not is_paid and (remaining_credits <= 20 or estimated_credits_spent >= 80 or task_count >= 5) then 'high_intent_unpaid'
      when task_count = 0 and remaining_credits in (100, 180, 500) then 'never_activated'
      when task_count > 0 and estimated_credits_spent < 30 and not is_paid then 'shallow_trial'
      when task_count >= 1 and estimated_credits_spent >= 30 and not is_paid then 'activated'
      else 'other'
    end
  `
}

function recommendedActionSql() {
  return `
    case ${segmentSql()}
      when 'never_activated' then '发送新手引导邮件'
      when 'shallow_trial' then '检查首次生成质量'
      when 'activated' then '发送模板 / 使用技巧'
      when 'high_intent_unpaid' then '人工跟进，询问未付费原因'
      when 'exhausted_unpaid' then '提供限时升级优惠或收集反馈'
      when 'paid' then '访谈并重点留存'
      when 'risky_or_abuse' then '观察 / 限速 / 从增长指标中排除'
      when 'internal_or_test' then '从核心指标中排除'
      else '人工复核'
    end
  `
}

function safeJsonParse(value) {
  if (!value || typeof value !== 'string') return null
  const trimmed = value.trim()
  if (!trimmed || !['{', '['].includes(trimmed[0])) return null

  try {
    return JSON.parse(trimmed)
  } catch {
    return null
  }
}

function maybeParseNestedJson(value) {
  if (typeof value !== 'string') return value
  return safeJsonParse(value) ?? value
}

function collectUrls(value, urls = new Set(), depth = 0, skipKeys = new Set()) {
  if (depth > 8 || value === null || value === undefined) return urls

  const parsed = maybeParseNestedJson(value)
  if (typeof parsed === 'string') {
    const matches = parsed.match(/https?:\/\/[^\s"'<>\\]+/g) || []
    for (const match of matches) {
      urls.add(match.replace(/[),.;\]]+$/, ''))
    }
    return urls
  }

  if (Array.isArray(parsed)) {
    for (const item of parsed) collectUrls(item, urls, depth + 1, skipKeys)
    return urls
  }

  if (typeof parsed === 'object') {
    for (const [key, item] of Object.entries(parsed)) {
      if (skipKeys.has(key)) continue
      collectUrls(item, urls, depth + 1, skipKeys)
    }
  }

  return urls
}

function urlsFromJsonText(value, skipKeys = new Set()) {
  const parsed = safeJsonParse(value)
  if (!parsed) return []
  return [...collectUrls(parsed, new Set(), 0, skipKeys)]
}

function assetType(url) {
  const clean = url.split('?')[0].toLowerCase()
  if (/\.(png|jpe?g|webp|gif|avif)$/.test(clean)) return 'image'
  if (/\.(mp4|webm|mov|m4v)$/.test(clean)) return 'video'
  if (/\.(mp3|wav|m4a|aac)$/.test(clean)) return 'audio'
  return 'file'
}

function toAssets(urls) {
  const seen = new Set()
  return urls
    .filter((url) => typeof url === 'string' && /^https?:\/\//.test(url))
    .filter((url) => {
      if (seen.has(url)) return false
      seen.add(url)
      return true
    })
    .slice(0, 20)
    .map((url) => {
      let host = ''
      try {
        host = new URL(url).host
      } catch {}
      return { url, type: assetType(url), host }
    })
}

function promptCategory(prompt = '') {
  if (new RegExp(NSFW_PATTERN, 'i').test(prompt)) return 'adult_or_nsfw'
  if (new RegExp(ABUSE_PATTERN, 'i').test(prompt)) return 'abuse_test'
  if (/(marketing|ad|brand|commercial|ecommerce)/i.test(prompt)) return 'marketing_video'
  if (/(portrait|headshot|selfie|face|avatar)/i.test(prompt)) return 'portrait'
  if (/(anime|manga|cartoon|waifu|hentai)/i.test(prompt)) return 'anime'
  if (/(product|sku|catalog|packshot)/i.test(prompt)) return 'product_image'
  if (/(tweet|tiktok|instagram|social|post)/i.test(prompt)) return 'social_media'
  if (/(meme|funny|joke)/i.test(prompt)) return 'meme'
  return 'unknown'
}

function riskLevel(prompt = '') {
  if (new RegExp(NSFW_PATTERN, 'i').test(prompt)) return 'high'
  if (new RegExp(ABUSE_PATTERN, 'i').test(prompt)) return 'high'
  if (/(kiss|sexy|bikini|underwear|hentai)/i.test(prompt)) return 'medium'
  return 'low'
}

function promptLanguage(prompt = '') {
  const cjkCount = (prompt.match(/[\u3400-\u9fff]/g) || []).length
  const latinCount = (prompt.match(/[a-z]/gi) || []).length
  if (cjkCount > 0 && cjkCount >= Math.max(1, latinCount / 4)) return 'zh'
  if (latinCount > 0) return 'en'
  return 'unknown'
}

function escapeRegex(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

function replacePhrases(text, phraseMap) {
  let output = text
  for (const [from, to] of phraseMap) {
    const pattern = /^[a-z0-9 -]+$/i.test(from)
      ? new RegExp(`\\b${escapeRegex(from).replace(/\\ /g, '\\s+')}\\b`, 'gi')
      : new RegExp(escapeRegex(from), 'g')
    output = output.replace(pattern, to)
  }
  return output
}

const EN_TO_ZH_PROMPT_PHRASES = [
  ['reference to video', '参考图生成视频'],
  ['image to video', '图生视频'],
  ['text to video', '文生视频'],
  ['text to image', '文生图'],
  ['image to image', '图生图'],
  ['product photo', '商品图'],
  ['product image', '商品图'],
  ['marketing video', '营销视频'],
  ['social media', '社交媒体'],
  ['cinematic', '电影感'],
  ['realistic', '写实'],
  ['photorealistic', '照片级写实'],
  ['high quality', '高质量'],
  ['ultra detailed', '超细节'],
  ['beautiful woman', '美丽女性',
  ],
  ['young woman', '年轻女性'],
  ['woman', '女性'],
  ['man', '男性'],
  ['girl', '女孩'],
  ['boy', '男孩'],
  ['portrait', '人像'],
  ['avatar', '头像'],
  ['anime', '动漫'],
  ['cartoon', '卡通'],
  ['manga', '漫画'],
  ['kiss', '亲吻'],
  ['french kiss', '法式亲吻'],
  ['dance', '跳舞'],
  ['dancing', '跳舞'],
  ['smile', '微笑'],
  ['smiling', '微笑'],
  ['face', '脸部'],
  ['close up', '特写'],
  ['close-up', '特写'],
  ['full body', '全身'],
  ['background', '背景'],
  ['beach', '海滩'],
  ['street', '街道'],
  ['room', '房间'],
  ['office', '办公室'],
  ['camera', '镜头'],
  ['lighting', '光线'],
  ['style', '风格'],
  ['video', '视频'],
  ['image', '图片'],
  ['photo', '照片'],
  ['nude', '裸体'],
  ['naked', '裸体'],
  ['porn', '色情'],
  ['erotic', '情色'],
  ['explicit', '露骨'],
]

const ZH_TO_EN_PROMPT_PHRASES = [
  ['参考图生成视频', 'reference to video'],
  ['图生视频', 'image to video'],
  ['文生视频', 'text to video'],
  ['文生图', 'text to image'],
  ['图生图', 'image to image'],
  ['商品图', 'product image'],
  ['营销视频', 'marketing video'],
  ['社交媒体', 'social media'],
  ['电影感', 'cinematic'],
  ['写实', 'realistic'],
  ['高质量', 'high quality'],
  ['超细节', 'ultra detailed'],
  ['美丽女性', 'beautiful woman'],
  ['年轻女性', 'young woman'],
  ['女性', 'woman'],
  ['男性', 'man'],
  ['女孩', 'girl'],
  ['男孩', 'boy'],
  ['人像', 'portrait'],
  ['头像', 'avatar'],
  ['动漫', 'anime'],
  ['卡通', 'cartoon'],
  ['漫画', 'manga'],
  ['亲吻', 'kiss'],
  ['法式亲吻', 'french kiss'],
  ['跳舞', 'dance'],
  ['微笑', 'smile'],
  ['脸部', 'face'],
  ['特写', 'close-up'],
  ['全身', 'full body'],
  ['背景', 'background'],
  ['海滩', 'beach'],
  ['街道', 'street'],
  ['房间', 'room'],
  ['办公室', 'office'],
  ['镜头', 'camera'],
  ['光线', 'lighting'],
  ['风格', 'style'],
  ['视频', 'video'],
  ['图片', 'image'],
  ['照片', 'photo'],
  ['裸体', 'nude'],
  ['色情', 'porn'],
  ['情色', 'erotic'],
  ['露骨', 'explicit'],
]

function promptTextForLanguage(prompt, targetLanguage, category) {
  const language = promptLanguage(prompt)
  if (targetLanguage === 'en' && language === 'en') return { text: prompt, source: 'original' }
  if (targetLanguage === 'zh' && language === 'zh') return { text: prompt, source: 'original' }

  const translated = targetLanguage === 'zh'
    ? replacePhrases(prompt, EN_TO_ZH_PROMPT_PHRASES)
    : replacePhrases(prompt, ZH_TO_EN_PROMPT_PHRASES)

  if (translated !== prompt) {
    return { text: translated, source: 'local_partial' }
  }

  if (targetLanguage === 'zh') {
    return {
      text: `本地安全摘要：${CATEGORY_LABELS_ZH[category] || '未知'}。数据库未保存中文翻译；为避免外发敏感 prompt，这里不调用第三方翻译。`,
      source: 'local_summary',
    }
  }

  return {
    text: `Local safe summary: ${CATEGORY_LABELS_EN[category] || 'unknown'}. No English translation is stored in the database; third-party translation is disabled for prompt privacy.`,
    source: 'local_summary',
  }
}

function enrichPromptMaterialRows(rows) {
  const outputSkipKeys = new Set([
    'param',
    'paramJson',
    'payload',
    'input',
    'image_urls',
    'imageUrls',
    'images',
    'input_urls',
    'input_images',
    'input_videos',
    'reference_image_urls',
    'sourceUrl',
    'subjects',
  ])

  return rows.map((row) => {
    const inputAssets = toAssets(urlsFromJsonText(row.options))
    const outputAssets = toAssets([
      ...urlsFromJsonText(row.task_info),
      ...urlsFromJsonText(row.task_result, outputSkipKeys),
    ])
    const category = promptCategory(row.prompt)
    const risk = riskLevel(row.prompt)
    const promptEnglish = promptTextForLanguage(row.prompt, 'en', category)
    const promptChinese = promptTextForLanguage(row.prompt, 'zh', category)

    return {
      id: row.id,
      email: row.email,
      name: row.name,
      user_segment: row.user_segment,
      created_at: row.created_at,
      media_type: row.media_type,
      provider: row.provider,
      model: row.model,
      tool_slug: row.tool_slug,
      task_type: row.scene,
      status: row.status,
      cost_credits: row.cost_credits,
      duration_seconds: row.duration_seconds,
      prompt: row.prompt,
      prompt_length: row.prompt?.length || 0,
      prompt_language: promptLanguage(row.prompt),
      prompt_english: promptEnglish.text,
      prompt_chinese: promptChinese.text,
      prompt_english_source: promptEnglish.source,
      prompt_chinese_source: promptChinese.source,
      prompt_category: category,
      risk_level: risk,
      input_assets: inputAssets,
      output_assets: outputAssets,
      input_asset_count: inputAssets.length,
      output_asset_count: outputAssets.length,
      has_material: inputAssets.length > 0 || outputAssets.length > 0,
      failure_message: extractFailureMessage(row.task_info, row.task_result),
    }
  })
}

function summarizePromptMaterials(rows) {
  const summary = {
    total_tasks: rows.length,
    tasks_with_input_assets: rows.filter((row) => row.input_asset_count > 0).length,
    tasks_with_output_assets: rows.filter((row) => row.output_asset_count > 0).length,
    high_risk_tasks: rows.filter((row) => row.risk_level === 'high').length,
    failed_tasks: rows.filter((row) => row.status === 'failed').length,
    categories: {},
    media_types: {},
  }

  for (const row of rows) {
    summary.categories[row.prompt_category] = (summary.categories[row.prompt_category] || 0) + 1
    summary.media_types[row.media_type] = (summary.media_types[row.media_type] || 0) + 1
  }

  return summary
}

function extractFailureMessage(taskInfo, taskResult) {
  const values = [safeJsonParse(taskInfo), safeJsonParse(taskResult)]
  for (const value of values) {
    if (!value || typeof value !== 'object') continue
    for (const key of ['errorMessage', 'error_message', 'failMsg', 'message', 'error']) {
      const message = value[key]
      if (typeof message === 'string' && message.trim()) return message.trim().slice(0, 240)
    }
  }
  return null
}

async function queryJson(client, sql, params) {
  const result = await client.query(sql, params)
  return result.rows
}

async function getOverviewMetrics(client, params, includeInternal) {
  const rows = await queryJson(client, `
    ${baseCtes(includeInternal)}
    select
      (select count(*)::int from public."user") as total_users,
      count(*)::int as real_users,
      count(*) filter (where is_paid)::int as paid_users,
      round(100.0 * count(*) filter (where is_paid) / nullif(count(*), 0), 2)::float as paid_conversion_rate,
      count(*) filter (where task_count > 0)::int as activated_users,
      round(100.0 * count(*) filter (where task_count > 0) / nullif(count(*), 0), 2)::float as activation_rate,
      coalesce(sum(task_count), 0)::int as total_ai_tasks,
      round(100.0 * coalesce(sum(success_task_count), 0) / nullif(coalesce(sum(task_count), 0), 0), 2)::float as task_success_rate,
      coalesce(sum(estimated_credits_spent), 0)::int as total_credits_spent,
      count(*) filter (where not is_paid and (remaining_credits <= 20 or estimated_credits_spent >= 80 or task_count >= 5))::int as high_intent_unpaid_users,
      count(*) filter (where not is_paid and remaining_credits = 0)::int as exhausted_unpaid_users,
      count(*) filter (where risk_task_count > 0)::int as risky_nsfw_users,
      count(*) filter (where email_verified)::int as email_verified_users,
      count(*) filter (where success_task_count > 0)::int as first_success_users,
      count(*) filter (where success_task_count >= 3)::int as three_success_users,
      count(*) filter (where estimated_credits_spent >= 50)::int as fifty_credit_users,
      count(*) filter (where remaining_credits <= 20)::int as low_credit_users,
      count(*) filter (where checkout_started)::int as checkout_started_users
    from users_enriched
  `, params)

  return rows[0]
}

async function getFunnelMetrics(client, params, includeInternal) {
  const rows = await queryJson(client, `
    ${baseCtes(includeInternal)}
    , aggregate_counts as (
      select
        count(*)::int as registered,
        count(*) filter (where email_verified)::int as email_verified,
        count(*) filter (where task_count > 0)::int as first_task_created,
        count(*) filter (where success_task_count > 0)::int as first_task_success,
        count(*) filter (where success_task_count >= 3)::int as three_successful_tasks,
        count(*) filter (where estimated_credits_spent >= 50)::int as fifty_credits_spent,
        count(*) filter (where remaining_credits <= 20)::int as low_credits_remaining,
        count(*) filter (where checkout_started)::int as checkout_started,
        count(*) filter (where is_paid)::int as paid
      from users_enriched
    )
    select f.step, f.user_count
    from aggregate_counts a
    cross join lateral (
      values
        ('注册用户', a.registered),
        ('邮箱已验证', a.email_verified),
        ('创建首个任务', a.first_task_created),
        ('首次成功生成', a.first_task_success),
        ('成功生成 3 次以上', a.three_successful_tasks),
        ('消耗 50+ 积分', a.fifty_credits_spent),
        ('剩余积分 <= 20', a.low_credits_remaining),
        ('开始结账', a.checkout_started),
        ('已付费', a.paid)
    ) as f(step, user_count)
  `, params)

  const registered = rows[0]?.user_count || 0
  return rows.map((row, index) => {
    const prev = index > 0 ? rows[index - 1].user_count : null
    return {
      ...row,
      from_previous_rate: prev ? Number(((row.user_count / prev) * 100).toFixed(2)) : 100,
      from_registered_rate: registered ? Number(((row.user_count / registered) * 100).toFixed(2)) : 0,
    }
  })
}

async function getUserSegments(client, params, includeInternal) {
  return queryJson(client, `
    ${baseCtes(includeInternal)}
    select
      email,
      nullif(name, '') as name,
      created_at,
      email_verified,
      remaining_credits,
      estimated_credits_spent,
      task_count,
      success_task_count,
      failed_task_count,
      first_task_at,
      last_task_at,
      favorite_provider,
      favorite_model,
      favorite_tool,
      is_paid,
      paid_amount,
      ${segmentSql()} as segment,
      ${recommendedActionSql()} as recommended_action,
      latest_prompt_category,
      latest_risk_level
    from users_enriched
    order by
      case ${segmentSql()}
        when 'high_intent_unpaid' then 1
        when 'exhausted_unpaid' then 2
        when 'paid' then 3
        when 'risky_or_abuse' then 4
        when 'activated' then 5
        when 'shallow_trial' then 6
        when 'never_activated' then 7
        else 8
      end,
      estimated_credits_spent desc,
      task_count desc,
      created_at desc
    limit 500
  `, params)
}

async function getCreditDistribution(client, params, includeInternal) {
  return queryJson(client, `
    ${baseCtes(includeInternal)}
    , bucketed as (
      select
        case
          when remaining_credits = 0 then '0'
          when remaining_credits between 1 and 20 then '1-20'
          when remaining_credits between 21 and 50 then '21-50'
          when remaining_credits between 51 and 99 then '51-99'
          when remaining_credits = 100 then '100'
          else '>100'
        end as bucket,
        is_paid,
        task_count,
        success_task_count
      from users_enriched
    )
    select
      bucket,
      count(*)::int as user_count,
      count(*) filter (where is_paid)::int as paid_count,
      count(*) filter (where not is_paid)::int as unpaid_count,
      round(avg(task_count), 2)::float as avg_task_count,
      round(avg(success_task_count), 2)::float as avg_success_task_count
    from bucketed
    group by bucket
    order by case bucket when '0' then 1 when '1-20' then 2 when '21-50' then 3 when '51-99' then 4 when '100' then 5 else 6 end
  `, params)
}

async function getModelPerformance(client, params, includeInternal, sort = 'task_count') {
  const sortMap = {
    task_count: 'task_count desc',
    unique_users: 'unique_users desc',
    success_rate: 'success_rate desc nulls last',
    total_credits_spent: 'total_credits_spent desc',
  }

  return queryJson(client, `
    ${baseCtes(includeInternal)}
    , scoped_users as (
      select id, is_paid from users_enriched
    )
    select
      t.provider,
      t.model,
      coalesce(t.template_slug, t.scene, '') as tool_slug,
      t.scene as task_type,
      t.media_type,
      count(*)::int as task_count,
      count(distinct t.user_id)::int as unique_users,
      count(*) filter (where t.status = 'success')::int as success_count,
      count(*) filter (where t.status = 'failed')::int as failed_count,
      round(100.0 * count(*) filter (where t.status = 'success') / nullif(count(*), 0), 2)::float as success_rate,
      round(avg(extract(epoch from (t.updated_at - t.created_at))) filter (where t.updated_at > t.created_at), 2)::float as avg_duration_seconds,
      coalesce(sum(t.cost_credits) filter (where t.status = 'success'), 0)::int as total_credits_spent,
      round(avg(t.cost_credits) filter (where t.status = 'success'), 2)::float as avg_credits_per_task,
      count(distinct t.user_id) filter (where su.is_paid)::int as paid_users_after_use,
      count(*) filter (where t.prompt ~* '${NSFW_PATTERN}')::int as risk_task_count
    from public.ai_task t
    join scoped_users su on su.id = t.user_id
    where t.deleted_at is null
      and ($1::timestamptz is null or t.created_at >= $1::timestamptz)
    group by t.provider, t.model, coalesce(t.template_slug, t.scene, ''), t.scene, t.media_type
    order by ${sortMap[sort] || sortMap.task_count}, task_count desc
    limit 100
  `, params)
}

async function getHighIntentUnpaidUsers(client, params, includeInternal) {
  return queryJson(client, `
    ${baseCtes(includeInternal)}
    select
      email,
      nullif(name, '') as name,
      remaining_credits,
      estimated_credits_spent,
      task_count,
      success_task_count,
      last_task_at,
      favorite_model,
      favorite_tool,
      latest_prompt_category,
      ${recommendedActionSql()} as recommended_action
    from users_enriched
    where not is_paid
      and (remaining_credits <= 20 or estimated_credits_spent >= 80 or task_count >= 5)
    order by remaining_credits asc, estimated_credits_spent desc, task_count desc
    limit 200
  `, params)
}

async function getPaidUserDeepDive(client, params, includeInternal) {
  return queryJson(client, `
    ${baseCtes(includeInternal)}
    select
      email,
      nullif(name, '') as name,
      plan,
      paid_at,
      paid_amount,
      (
        select coalesce(sum(-c.credits), 0)::int
        from public.credit c
        where c.user_id = users_enriched.id
          and c.transaction_type = 'consume'
          and c.status = 'active'
          and c.deleted_at is null
          and c.created_at < users_enriched.paid_at
      ) as credits_before_payment,
      remaining_credits as credits_after_payment,
      (
        select count(*)::int
        from public.ai_task t
        where t.user_id = users_enriched.id
          and t.deleted_at is null
          and t.created_at < users_enriched.paid_at
      ) as tasks_before_payment,
      (
        select count(*)::int
        from public.ai_task t
        where t.user_id = users_enriched.id
          and t.deleted_at is null
          and t.created_at >= users_enriched.paid_at
      ) as tasks_after_payment,
      last_task_at as last_active_at,
      (
        select t.model
        from public.ai_task t
        where t.user_id = users_enriched.id
          and t.deleted_at is null
          and t.created_at >= users_enriched.paid_at
        group by t.model
        order by count(*) desc, max(t.created_at) desc
        limit 1
      ) as favorite_model_after_payment,
      (
        select round(100.0 * count(*) filter (where t.status = 'success') / nullif(count(*), 0), 2)::float
        from public.ai_task t
        where t.user_id = users_enriched.id
          and t.deleted_at is null
          and t.created_at >= users_enriched.paid_at
      ) as success_rate_after_payment
    from users_enriched
    where is_paid
    order by paid_at desc
  `, params)
}

async function getRiskAnalytics(client, params, includeInternal) {
  const totals = await queryJson(client, `
    ${baseCtes(includeInternal)}
    select
      coalesce(sum(risk_task_count), 0)::int as risk_task_count,
      count(*) filter (where risk_task_count > 0)::int as risk_user_count,
      coalesce(sum(risk_credits_spent), 0)::int as risk_credits_spent
    from users_enriched
  `, params)
  const byCategory = await queryJson(client, `
    ${baseCtes(includeInternal)}
    , scoped_tasks as (
      select
        t.user_id,
        case
          when t.prompt ~* '${NSFW_PATTERN}' then 'adult_or_nsfw'
          when t.prompt ~* '(bypass|jailbreak|illegal|weapon|violence)' then 'abuse_test'
          when t.prompt ~* '(marketing|ad|product|brand|commercial|ecommerce)' then 'marketing_video'
          when t.prompt ~* '(portrait|headshot|selfie|face|avatar)' then 'portrait'
          when t.prompt ~* '(anime|manga|cartoon|waifu)' then 'anime'
          when t.prompt ~* '(product|sku|catalog|packshot)' then 'product_image'
          when t.prompt ~* '(tweet|tiktok|instagram|social|post)' then 'social_media'
          when t.prompt ~* '(meme|funny|joke)' then 'meme'
          else 'unknown'
        end as prompt_category,
        case
          when t.prompt ~* '${NSFW_PATTERN}' then 'high'
          when t.prompt ~* '(bypass|jailbreak|illegal|weapon|violence)' then 'high'
          when t.prompt ~* '(kiss|sexy|bikini|underwear)' then 'medium'
          else 'low'
        end as risk_level,
        t.cost_credits,
        t.status
      from public.ai_task t
      join users_enriched u on u.id = t.user_id
      where t.deleted_at is null
        and ($1::timestamptz is null or t.created_at >= $1::timestamptz)
    )
    select
      prompt_category,
      risk_level,
      count(*)::int as task_count,
      count(distinct user_id)::int as user_count,
      coalesce(sum(cost_credits) filter (where status = 'success'), 0)::int as credits_spent
    from scoped_tasks
    group by prompt_category, risk_level
    order by task_count desc
  `, params)

  return { ...totals[0], by_category: byCategory }
}

async function getPromptMaterialTasks(client, params, includeInternal) {
  const rows = await queryJson(client, `
    ${baseCtes(includeInternal)}
    , segmented_users as (
      select
        *,
        ${segmentSql()} as user_segment
      from users_enriched
    )
    select
      t.id,
      su.email,
      nullif(su.name, '') as name,
      su.user_segment,
      t.created_at,
      t.media_type,
      t.provider,
      t.model,
      coalesce(t.template_slug, t.scene, '') as tool_slug,
      t.scene,
      t.status,
      t.cost_credits,
      round(extract(epoch from (t.updated_at - t.created_at)))::int as duration_seconds,
      t.prompt,
      t.options,
      t.task_info,
      t.task_result
    from public.ai_task t
    join segmented_users su on su.id = t.user_id
    where t.deleted_at is null
      and ($1::timestamptz is null or t.created_at >= $1::timestamptz)
    order by t.created_at desc
    limit 300
  `, params)

  const tasks = enrichPromptMaterialRows(rows)
  return {
    summary: summarizePromptMaterials(tasks),
    tasks,
  }
}

async function getAnalytics(query) {
  const range = query.range || 'all_time'
  const includeInternal = query.include_internal === 'true'
  const sort = query.sort || 'task_count'
  const startAt = getStartAt(range)
  const params = [startAt]
  const client = await connectReadOnly()

  try {
    const overview = await getOverviewMetrics(client, params, includeInternal)
    const funnel = await getFunnelMetrics(client, params, includeInternal)
    const userSegments = await getUserSegments(client, params, includeInternal)
    const creditDistribution = await getCreditDistribution(client, params, includeInternal)
    const modelPerformance = await getModelPerformance(client, params, includeInternal, sort)
    const highIntentUnpaidUsers = await getHighIntentUnpaidUsers(client, params, includeInternal)
    const paidUserDeepDive = await getPaidUserDeepDive(client, params, includeInternal)
    const riskAnalytics = await getRiskAnalytics(client, params, includeInternal)
    const promptMaterials = await getPromptMaterialTasks(client, params, includeInternal)

    await client.query('commit')

    return {
      generated_at: new Date().toISOString(),
      filters: { range, include_internal: includeInternal, sort },
      overview,
      funnel,
      user_segments: userSegments,
      credit_distribution: creditDistribution,
      model_performance: modelPerformance,
      high_intent_unpaid_users: highIntentUnpaidUsers,
      paid_user_deep_dive: paidUserDeepDive,
      risk_analytics: riskAnalytics,
      prompt_materials: promptMaterials,
    }
  } catch (error) {
    try {
      await client.query('rollback')
    } catch {}
    throw error
  } finally {
    await client.end()
  }
}

function jsonResponse(res, statusCode, payload) {
  res.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
  })
  res.end(JSON.stringify(payload))
}

function htmlResponse(res, html) {
  res.writeHead(200, {
    'content-type': 'text/html; charset=utf-8',
    'cache-control': 'no-store',
  })
  res.end(html)
}

function pageHtml() {
  return `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>PopcornAI 数据分析看板</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #0b0f14;
      --panel: #121820;
      --panel-2: #161f29;
      --border: #253241;
      --text: #e7eef7;
      --muted: #8fa1b5;
      --green: #46d28c;
      --yellow: #f0c85a;
      --red: #ef6b73;
      --blue: #65a7ff;
    }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: var(--bg); color: var(--text); }
    header { position: sticky; top: 0; z-index: 2; border-bottom: 1px solid var(--border); background: rgba(11, 15, 20, .94); backdrop-filter: blur(12px); }
    .wrap { width: min(1480px, calc(100vw - 36px)); margin: 0 auto; }
    .top { display: flex; align-items: center; justify-content: space-between; gap: 18px; min-height: 72px; }
    h1 { margin: 0; font-size: 20px; font-weight: 760; letter-spacing: 0; }
    .sub { margin-top: 4px; color: var(--muted); font-size: 13px; }
    .filters { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
    select, input, button { background: var(--panel-2); color: var(--text); border: 1px solid var(--border); border-radius: 7px; padding: 9px 10px; font: inherit; font-size: 13px; }
    input[type="checkbox"] { width: 16px; height: 16px; accent-color: var(--blue); }
    button { cursor: pointer; }
    button:hover { border-color: #3b526b; }
    main { padding: 24px 0 48px; }
    section { margin-top: 22px; }
    h2 { margin: 0 0 12px; font-size: 15px; font-weight: 740; color: #f3f7fb; letter-spacing: 0; }
    .cards { display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 12px; }
    .card, .panel { background: var(--panel); border: 1px solid var(--border); border-radius: 8px; }
    .card { padding: 14px; min-height: 92px; }
    .label { color: var(--muted); font-size: 12px; }
    .value { margin-top: 8px; font-size: 25px; font-weight: 760; line-height: 1; }
    .hint { margin-top: 8px; color: var(--muted); font-size: 12px; }
    .grid2 { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
    .panel { padding: 14px; overflow: hidden; }
    .bar-row { display: grid; grid-template-columns: 180px 80px 1fr 92px 92px; gap: 10px; align-items: center; padding: 9px 0; border-bottom: 1px solid rgba(37, 50, 65, .6); font-size: 13px; }
    .bar-row:last-child { border-bottom: 0; }
    .bar { height: 8px; border-radius: 999px; background: #243244; overflow: hidden; }
    .bar > span { display: block; height: 100%; background: var(--blue); }
    .toolbar { display: flex; gap: 10px; align-items: center; justify-content: space-between; margin-bottom: 10px; flex-wrap: wrap; }
    .toolbar-left { display: flex; gap: 10px; flex-wrap: wrap; }
    .table-wrap { overflow: auto; border: 1px solid var(--border); border-radius: 8px; }
    table { width: 100%; border-collapse: collapse; min-width: 980px; font-size: 13px; }
    th, td { padding: 10px 11px; border-bottom: 1px solid rgba(37, 50, 65, .75); text-align: left; white-space: nowrap; }
    th { position: sticky; top: 0; background: #111923; color: #b8c7d9; font-size: 12px; font-weight: 680; z-index: 1; }
    tbody tr:hover { background: rgba(255, 255, 255, .025); }
    .pill { display: inline-flex; align-items: center; height: 23px; padding: 0 8px; border-radius: 999px; border: 1px solid var(--border); color: #d8e4f2; background: #111923; font-size: 12px; }
    .pill.green { color: var(--green); border-color: rgba(70, 210, 140, .35); }
    .pill.yellow { color: var(--yellow); border-color: rgba(240, 200, 90, .35); }
    .pill.red { color: var(--red); border-color: rgba(239, 107, 115, .35); }
    details { max-width: 760px; }
    summary { cursor: pointer; color: #d7e6f7; }
    pre { margin: 10px 0; padding: 10px; max-width: 720px; max-height: 180px; overflow: auto; border: 1px solid var(--border); border-radius: 7px; background: #0d131b; color: #dfeaf6; white-space: pre-wrap; word-break: break-word; font-size: 12px; line-height: 1.5; }
    .detail-label { margin-top: 12px; color: var(--muted); font-size: 12px; }
    .prompt-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; max-width: 980px; }
    .prompt-grid pre { max-width: none; }
    .asset-grid { display: grid; grid-template-columns: repeat(4, minmax(100px, 1fr)); gap: 8px; margin-top: 8px; max-width: 720px; }
    .asset { display: block; width: 100%; min-height: 74px; padding: 0; border: 1px solid var(--border); border-radius: 7px; background: #0d131b; color: var(--text); text-align: left; text-decoration: none; overflow: hidden; cursor: pointer; }
    .asset img, .asset video { display: block; width: 100%; height: 82px; object-fit: cover; background: #080c11; }
    .asset span { display: block; padding: 7px; color: var(--muted); font-size: 11px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .asset-box { height: 82px; display: flex !important; align-items: center; justify-content: center; color: #d7e6f7 !important; }
    .modal[hidden] { display: none; }
    .modal { position: fixed; inset: 0; z-index: 20; display: flex; align-items: center; justify-content: center; padding: 24px; background: rgba(3, 7, 11, .82); backdrop-filter: blur(8px); }
    .modal-content { width: min(1120px, calc(100vw - 48px)); max-height: calc(100vh - 48px); border: 1px solid var(--border); border-radius: 8px; background: #0b0f14; box-shadow: 0 24px 80px rgba(0, 0, 0, .45); overflow: hidden; }
    .modal-top { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 10px 12px; border-bottom: 1px solid var(--border); }
    .modal-title { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: var(--muted); font-size: 12px; }
    .modal-body { display: flex; align-items: center; justify-content: center; min-height: 220px; max-height: calc(100vh - 112px); padding: 12px; overflow: auto; background: #070a0f; }
    .modal-body img, .modal-body video { max-width: 100%; max-height: calc(100vh - 140px); border-radius: 6px; object-fit: contain; }
    .modal-body pre { max-width: 100%; max-height: 60vh; }
    .muted { color: var(--muted); }
    .error { border: 1px solid rgba(239, 107, 115, .45); background: rgba(239, 107, 115, .08); color: #ffd5d8; padding: 14px; border-radius: 8px; }
    .loading { color: var(--muted); padding: 18px 0; }
    @media (max-width: 1100px) { .cards { grid-template-columns: repeat(3, 1fr); } .grid2, .prompt-grid { grid-template-columns: 1fr; } }
    @media (max-width: 720px) { .cards { grid-template-columns: repeat(2, 1fr); } .top { align-items: flex-start; flex-direction: column; padding: 14px 0; } .wrap { width: min(100vw - 22px, 1480px); } }
  </style>
</head>
<body>
  <header>
    <div class="wrap top">
      <div>
        <h1>PopcornAI 内部数据分析看板</h1>
        <div class="sub" id="subtitle">只读数据源 · 默认排除管理员 / 测试 / 内部账号</div>
      </div>
      <div class="filters">
        <select id="range">
          <option value="all_time">全部时间</option>
          <option value="last_30d">近 30 天</option>
          <option value="last_7d">近 7 天</option>
          <option value="last_24h">近 24 小时</option>
        </select>
        <select id="sort">
          <option value="task_count">模型排序：任务数</option>
          <option value="unique_users">模型排序：用户数</option>
          <option value="success_rate">模型排序：成功率</option>
          <option value="total_credits_spent">模型排序：积分消耗</option>
        </select>
        <label class="filters"><input type="checkbox" id="includeInternal" /> 包含内部/测试</label>
        <button id="refresh">刷新</button>
      </div>
    </div>
  </header>
  <main class="wrap">
    <div id="status" class="loading">正在加载真实数据库数据...</div>
    <div id="app" hidden>
      <section>
        <h2>总览</h2>
        <div class="cards" id="overviewCards"></div>
      </section>
      <section class="grid2">
        <div class="panel">
          <h2>用户漏斗</h2>
          <div id="funnel"></div>
        </div>
        <div class="panel">
          <h2>积分分布</h2>
          <div id="creditDistribution"></div>
        </div>
      </section>
      <section class="panel">
        <div class="toolbar">
          <h2>高意向未付费用户</h2>
          <input id="highIntentSearch" placeholder="搜索邮箱 / 模型 / 工具" />
        </div>
        <div class="table-wrap"><table id="highIntentTable"></table></div>
      </section>
      <section class="panel">
        <div class="toolbar">
          <div>
            <h2>Prompt 与素材分析</h2>
            <div class="sub">默认隐藏完整 prompt，展开单条任务后查看英文 / 中文 prompt、输入素材和输出结果</div>
          </div>
          <div class="toolbar-left">
            <input id="promptSearch" placeholder="搜索邮箱 / prompt / 模型 / 工具" />
            <select id="promptCategoryFilter"><option value="">全部分类</option></select>
            <select id="promptRiskFilter">
              <option value="">全部风险</option>
              <option value="low">低风险</option>
              <option value="medium">中风险</option>
              <option value="high">高风险</option>
            </select>
            <select id="promptStatusFilter">
              <option value="">全部状态</option>
              <option value="success">成功</option>
              <option value="failed">失败</option>
            </select>
          </div>
        </div>
        <div id="promptMaterialSummary"></div>
        <div class="table-wrap" style="margin-top: 12px;"><table id="promptMaterialTable"></table></div>
      </section>
      <section class="panel">
        <div class="toolbar">
          <h2>用户分层</h2>
          <div class="toolbar-left">
            <input id="segmentSearch" placeholder="搜索邮箱 / 分层 / 建议动作" />
            <select id="segmentFilter"><option value="">全部分层</option></select>
          </div>
        </div>
        <div class="table-wrap"><table id="segmentsTable"></table></div>
      </section>
      <section class="panel">
        <div class="toolbar">
          <h2>工具 / 模型表现</h2>
          <input id="modelSearch" placeholder="搜索服务商 / 模型 / 工具" />
        </div>
        <div class="table-wrap"><table id="modelTable"></table></div>
      </section>
      <section class="grid2">
        <div class="panel">
          <h2>付费用户深度分析</h2>
          <div class="table-wrap"><table id="paidTable"></table></div>
        </div>
        <div class="panel">
          <h2>风险 / 敏感使用分析</h2>
          <div id="riskSummary"></div>
          <div class="table-wrap" style="margin-top: 12px;"><table id="riskTable"></table></div>
        </div>
      </section>
    </div>
  </main>
  <div class="modal" id="assetModal" hidden>
    <div class="modal-content" role="dialog" aria-modal="true" aria-labelledby="assetModalTitle">
      <div class="modal-top">
        <div class="modal-title" id="assetModalTitle">素材预览</div>
        <button id="assetModalClose" type="button">关闭</button>
      </div>
      <div class="modal-body" id="assetModalBody"></div>
    </div>
  </div>
  <script>
    const state = { data: null };
    const fmt = (v) => v === null || v === undefined || v === '' ? '暂无数据' : v;
    const num = (v) => Number(v || 0).toLocaleString();
    const pct = (v) => v === null || v === undefined ? '暂无数据' : v + '%';
    const date = (v) => v ? new Date(v).toLocaleString() : '暂无数据';
    const segmentLabels = {
      internal_or_test: '内部 / 测试账号',
      never_activated: '未激活',
      shallow_trial: '浅度试用',
      activated: '已激活未付费',
      high_intent_unpaid: '高意向未付费',
      exhausted_unpaid: '积分用尽未付费',
      paid: '已付费',
      risky_or_abuse: '风险 / 滥用',
      other: '其他',
    };
    const riskLabels = { low: '低', medium: '中', high: '高' };
    const categoryLabels = {
      marketing_video: '营销视频',
      portrait: '人像 / 头像',
      anime: '动漫',
      product_image: '商品图',
      social_media: '社媒内容',
      meme: '梗图',
      adult_or_nsfw: '成人 / NSFW',
      abuse_test: '滥用测试',
      unknown: '未知',
    };
    const segmentLabel = (v) => segmentLabels[v] || fmt(v);
    const riskLabel = (v) => riskLabels[v] || fmt(v);
    const categoryLabel = (v) => categoryLabels[v] || fmt(v);
    const languageLabels = { en: '英文', zh: '中文', unknown: '未知' };
    const sourceLabels = { original: '原文', local_partial: '本地部分翻译', local_summary: '本地安全摘要' };
    const riskPill = (v) => '<span class="pill ' + (v === 'high' ? 'red' : v === 'medium' ? 'yellow' : 'green') + '">' + riskLabel(v) + '</span>';
    const segmentPill = (v) => {
      const cls = ['high_intent_unpaid', 'exhausted_unpaid', 'risky_or_abuse'].includes(v) ? 'red' : v === 'paid' ? 'green' : 'yellow';
      return '<span class="pill ' + cls + '">' + segmentLabel(v) + '</span>';
    };
    function escapeHtml(value) {
      return String(value ?? '').replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
    }
    function assetGrid(assets) {
      if (!assets || assets.length === 0) return '<span class="muted">暂无素材</span>';
      const visible = assets.slice(0, 8).map((asset) => {
        const url = escapeHtml(asset.url);
        const host = escapeHtml(asset.host || asset.type || '素材');
        if (asset.type === 'image') {
          return '<button class="asset" type="button" data-asset-type="image" data-asset-url="' + url + '" data-asset-title="' + host + '"><img src="' + url + '" loading="lazy" alt="" /><span>' + host + '</span></button>';
        }
        if (asset.type === 'video') {
          return '<button class="asset" type="button" data-asset-type="video" data-asset-url="' + url + '" data-asset-title="' + host + '"><span class="asset-box">视频素材</span><span>' + host + '</span></button>';
        }
        return '<button class="asset" type="button" data-asset-type="file" data-asset-url="' + url + '" data-asset-title="' + host + '"><span class="asset-box">' + escapeHtml(asset.type || '文件') + '</span><span>' + host + '</span></button>';
      }).join('');
      const more = assets.length > 8 ? '<div class="muted">还有 ' + (assets.length - 8) + ' 个素材未展开展示</div>' : '';
      return '<div class="asset-grid">' + visible + '</div>' + more;
    }
    function openAssetModal(type, url, title) {
      const modal = document.getElementById('assetModal');
      const body = document.getElementById('assetModalBody');
      document.getElementById('assetModalTitle').textContent = title || '素材预览';
      if (type === 'image') {
        body.innerHTML = '<img src="' + escapeHtml(url) + '" alt="" />';
      } else if (type === 'video') {
        body.innerHTML = '<video src="' + escapeHtml(url) + '" controls autoplay playsinline></video>';
      } else {
        body.innerHTML = '<pre>' + escapeHtml(url) + '</pre>';
      }
      modal.hidden = false;
    }
    function closeAssetModal() {
      const modal = document.getElementById('assetModal');
      document.getElementById('assetModalBody').innerHTML = '';
      modal.hidden = true;
    }
    function promptDetails(row) {
      return '<details><summary>查看 prompt / 素材（输入 ' + row.input_asset_count + '，输出 ' + row.output_asset_count + '）</summary>' +
        '<div class="detail-label">原始 Prompt（' + escapeHtml(languageLabels[row.prompt_language] || row.prompt_language) + '）</div><pre>' + escapeHtml(row.prompt) + '</pre>' +
        '<div class="prompt-grid">' +
          '<div><div class="detail-label">English Prompt <span class="pill">' + escapeHtml(sourceLabels[row.prompt_english_source] || row.prompt_english_source) + '</span></div><pre>' + escapeHtml(row.prompt_english) + '</pre></div>' +
          '<div><div class="detail-label">中文 Prompt <span class="pill">' + escapeHtml(sourceLabels[row.prompt_chinese_source] || row.prompt_chinese_source) + '</span></div><pre>' + escapeHtml(row.prompt_chinese) + '</pre></div>' +
        '</div>' +
        (row.failure_message ? '<div class="detail-label">失败信息</div><pre>' + escapeHtml(row.failure_message) + '</pre>' : '') +
        '<div class="detail-label">输入素材</div>' + assetGrid(row.input_assets) +
        '<div class="detail-label">输出结果</div>' + assetGrid(row.output_assets) +
        '</details>';
    }
    function renderCards(metrics) {
      const cards = [
        ['总用户数', metrics.total_users],
        ['真实用户数', metrics.real_users],
        ['付费用户数', metrics.paid_users, '付费转化率 ' + pct(metrics.paid_conversion_rate)],
        ['已激活用户数', metrics.activated_users, '激活率 ' + pct(metrics.activation_rate)],
        ['AI 任务总数', metrics.total_ai_tasks, '成功率 ' + pct(metrics.task_success_rate)],
        ['已消耗积分', metrics.total_credits_spent],
        ['高意向未付费', metrics.high_intent_unpaid_users],
        ['积分用尽未付费', metrics.exhausted_unpaid_users],
        ['风险 / 敏感用户', metrics.risky_nsfw_users],
        ['邮箱已验证', metrics.email_verified_users],
        ['首次成功生成', metrics.first_success_users],
        ['开始结账', metrics.checkout_started_users],
      ];
      document.getElementById('overviewCards').innerHTML = cards.map(([label, value, hint]) =>
        '<div class="card"><div class="label">' + label + '</div><div class="value">' + num(value) + '</div>' + (hint ? '<div class="hint">' + hint + '</div>' : '') + '</div>'
      ).join('');
    }
    function renderBars(id, rows, labelKey, valueKey, extra) {
      const max = Math.max(1, ...rows.map((r) => Number(r[valueKey] || 0)));
      document.getElementById(id).innerHTML = rows.map((row) => {
        const width = Math.round(Number(row[valueKey] || 0) / max * 100);
        return '<div class="bar-row"><div>' + escapeHtml(row[labelKey]) + '</div><strong>' + num(row[valueKey]) + '</strong><div class="bar"><span style="width:' + width + '%"></span></div>' + extra(row) + '</div>';
      }).join('');
    }
    function table(id, columns, rows) {
      document.getElementById(id).innerHTML =
        '<thead><tr>' + columns.map((c) => '<th>' + c.label + '</th>').join('') + '</tr></thead><tbody>' +
        rows.map((row) => '<tr>' + columns.map((c) => '<td>' + (c.html ? c.html(row) : escapeHtml(fmt(row[c.key]))) + '</td>').join('') + '</tr>').join('') +
        '</tbody>';
    }
    function filterRows(rows, search, fields) {
      const q = search.trim().toLowerCase();
      if (!q) return rows;
      return rows.filter((row) => fields.some((field) => {
        const value = String(row[field] ?? '').toLowerCase();
        const translated = [
          segmentLabel(row[field]),
          categoryLabel(row[field]),
          riskLabel(row[field]),
          segmentLabel(row.segment),
          categoryLabel(row.latest_prompt_category || row.prompt_category),
          riskLabel(row.latest_risk_level || row.risk_level),
        ].join(' ').toLowerCase();
        return value.includes(q) || translated.includes(q);
      }));
    }
    function renderTables() {
      const data = state.data;
      const highSearch = document.getElementById('highIntentSearch').value;
      table('highIntentTable', [
        { label: '邮箱', key: 'email' },
        { label: '剩余积分', key: 'remaining_credits' },
        { label: '已消耗积分', key: 'estimated_credits_spent' },
        { label: '任务数', key: 'task_count' },
        { label: '成功数', key: 'success_task_count' },
        { label: '最近使用', html: (r) => date(r.last_task_at) },
        { label: '偏好模型', key: 'favorite_model' },
        { label: '偏好工具', key: 'favorite_tool' },
        { label: '提示词分类', html: (r) => categoryLabel(r.latest_prompt_category) },
        { label: '建议动作', key: 'recommended_action' },
      ], filterRows(data.high_intent_unpaid_users, highSearch, ['email', 'favorite_model', 'favorite_tool', 'recommended_action']));
      const promptSearch = document.getElementById('promptSearch').value;
      const promptCategory = document.getElementById('promptCategoryFilter').value;
      const promptRisk = document.getElementById('promptRiskFilter').value;
      const promptStatus = document.getElementById('promptStatusFilter').value;
      let promptRows = filterRows(data.prompt_materials.tasks, promptSearch, ['email', 'prompt', 'prompt_english', 'prompt_chinese', 'provider', 'model', 'tool_slug', 'prompt_category', 'risk_level', 'user_segment']);
      if (promptCategory) promptRows = promptRows.filter((row) => row.prompt_category === promptCategory);
      if (promptRisk) promptRows = promptRows.filter((row) => row.risk_level === promptRisk);
      if (promptStatus) promptRows = promptRows.filter((row) => row.status === promptStatus);
      table('promptMaterialTable', [
        { label: '时间', html: (r) => date(r.created_at) },
        { label: '用户', key: 'email' },
        { label: '分层', html: (r) => segmentPill(r.user_segment) },
        { label: '类型', key: 'media_type' },
        { label: '模型 / 工具', html: (r) => escapeHtml([r.provider, r.model, r.tool_slug].filter(Boolean).join(' / ')) },
        { label: '状态', html: (r) => r.status === 'success' ? '<span class="pill green">成功</span>' : '<span class="pill red">失败</span>' },
        { label: '积分', key: 'cost_credits' },
        { label: '耗时秒', key: 'duration_seconds' },
        { label: '语言', html: (r) => escapeHtml(languageLabels[r.prompt_language] || r.prompt_language) },
        { label: '分类', html: (r) => categoryLabel(r.prompt_category) },
        { label: '风险', html: (r) => riskPill(r.risk_level) },
        { label: '素材', html: (r) => '输入 ' + r.input_asset_count + ' / 输出 ' + r.output_asset_count },
        { label: 'Prompt 与素材', html: promptDetails },
      ], promptRows);
      const segmentSearch = document.getElementById('segmentSearch').value;
      const segmentFilter = document.getElementById('segmentFilter').value;
      let segmentRows = filterRows(data.user_segments, segmentSearch, ['email', 'segment', 'recommended_action', 'favorite_model', 'favorite_tool']);
      if (segmentFilter) segmentRows = segmentRows.filter((row) => row.segment === segmentFilter);
      table('segmentsTable', [
        { label: '邮箱', key: 'email' },
        { label: '注册时间', html: (r) => date(r.created_at) },
        { label: '邮箱验证', html: (r) => r.email_verified ? '<span class="pill green">是</span>' : '<span class="pill">否</span>' },
        { label: '剩余积分', key: 'remaining_credits' },
        { label: '已消耗积分', key: 'estimated_credits_spent' },
        { label: '任务数', key: 'task_count' },
        { label: '成功数', key: 'success_task_count' },
        { label: '失败数', key: 'failed_task_count' },
        { label: '偏好工具 / 模型', html: (r) => escapeHtml([r.favorite_provider, r.favorite_model, r.favorite_tool].filter(Boolean).join(' / ')) },
        { label: '付费状态', html: (r) => r.is_paid ? '<span class="pill green">已付费</span>' : '<span class="pill">未付费</span>' },
        { label: '用户分层', html: (r) => segmentPill(r.segment) },
        { label: '风险等级', html: (r) => riskPill(r.latest_risk_level) },
        { label: '建议动作', key: 'recommended_action' },
      ], segmentRows);
      const modelSearch = document.getElementById('modelSearch').value;
      table('modelTable', [
        { label: '服务商', key: 'provider' },
        { label: '模型', key: 'model' },
        { label: '工具', key: 'tool_slug' },
        { label: '任务类型', key: 'task_type' },
        { label: '任务数', key: 'task_count' },
        { label: '使用用户', key: 'unique_users' },
        { label: '成功数', key: 'success_count' },
        { label: '失败数', key: 'failed_count' },
        { label: '成功率', html: (r) => pct(r.success_rate) },
        { label: '平均耗时秒', key: 'avg_duration_seconds' },
        { label: '消耗积分', key: 'total_credits_spent' },
        { label: '单次平均积分', key: 'avg_credits_per_task' },
        { label: '使用后付费用户', key: 'paid_users_after_use' },
        { label: '风险任务数', key: 'risk_task_count' },
      ], filterRows(data.model_performance, modelSearch, ['provider', 'model', 'tool_slug', 'task_type']));
      table('paidTable', [
        { label: '邮箱', key: 'email' },
        { label: '套餐', key: 'plan' },
        { label: '付费时间', html: (r) => date(r.paid_at) },
        { label: '付费金额', key: 'paid_amount' },
        { label: '付费前消耗积分', key: 'credits_before_payment' },
        { label: '付费后剩余积分', key: 'credits_after_payment' },
        { label: '付费前任务数', key: 'tasks_before_payment' },
        { label: '付费后任务数', key: 'tasks_after_payment' },
        { label: '最近活跃', html: (r) => date(r.last_active_at) },
        { label: '付费后偏好模型', key: 'favorite_model_after_payment' },
        { label: '付费后成功率', html: (r) => pct(r.success_rate_after_payment) },
      ], data.paid_user_deep_dive);
      table('riskTable', [
        { label: '分类', html: (r) => categoryLabel(r.prompt_category) },
        { label: '风险等级', html: (r) => riskPill(r.risk_level) },
        { label: '任务数', key: 'task_count' },
        { label: '用户数', key: 'user_count' },
        { label: '消耗积分', key: 'credits_spent' },
      ], data.risk_analytics.by_category);
    }
    function render(data) {
      state.data = data;
      document.getElementById('subtitle').textContent = '只读数据源 · 更新时间 ' + new Date(data.generated_at).toLocaleString();
      renderCards(data.overview);
      renderBars('funnel', data.funnel, 'step', 'user_count', (row) => '<span class="muted">上一步 ' + pct(row.from_previous_rate) + '</span><span class="muted">总转化 ' + pct(row.from_registered_rate) + '</span>');
      renderBars('creditDistribution', data.credit_distribution, 'bucket', 'user_count', (row) => '<span class="muted">付费 ' + num(row.paid_count) + '</span><span class="muted">平均任务 ' + fmt(row.avg_task_count) + '</span>');
      const promptSummary = data.prompt_materials.summary;
      document.getElementById('promptMaterialSummary').innerHTML =
        '<div class="cards" style="grid-template-columns: repeat(5, minmax(0, 1fr));">' +
        '<div class="card"><div class="label">任务样本</div><div class="value">' + num(promptSummary.total_tasks) + '</div></div>' +
        '<div class="card"><div class="label">有输入素材</div><div class="value">' + num(promptSummary.tasks_with_input_assets) + '</div></div>' +
        '<div class="card"><div class="label">有输出结果</div><div class="value">' + num(promptSummary.tasks_with_output_assets) + '</div></div>' +
        '<div class="card"><div class="label">失败任务</div><div class="value">' + num(promptSummary.failed_tasks) + '</div></div>' +
        '<div class="card"><div class="label">高风险任务</div><div class="value">' + num(promptSummary.high_risk_tasks) + '</div></div>' +
        '</div>';
      const categoryValues = [...new Set(data.prompt_materials.tasks.map((row) => row.prompt_category))];
      const categorySelect = document.getElementById('promptCategoryFilter');
      const selectedCategory = categorySelect.value;
      categorySelect.innerHTML = '<option value="">全部分类</option>' + categoryValues.map((v) => '<option value="' + escapeHtml(v) + '">' + escapeHtml(categoryLabel(v)) + '</option>').join('');
      categorySelect.value = selectedCategory;
      const segmentValues = [...new Set(data.user_segments.map((row) => row.segment))];
      const segmentSelect = document.getElementById('segmentFilter');
      const selected = segmentSelect.value;
      segmentSelect.innerHTML = '<option value="">全部分层</option>' + segmentValues.map((v) => '<option value="' + escapeHtml(v) + '">' + escapeHtml(segmentLabel(v)) + '</option>').join('');
      segmentSelect.value = selected;
      document.getElementById('riskSummary').innerHTML =
        '<div class="cards" style="grid-template-columns: repeat(3, minmax(0, 1fr));">' +
        '<div class="card"><div class="label">风险任务数</div><div class="value">' + num(data.risk_analytics.risk_task_count) + '</div></div>' +
        '<div class="card"><div class="label">风险用户数</div><div class="value">' + num(data.risk_analytics.risk_user_count) + '</div></div>' +
        '<div class="card"><div class="label">风险积分消耗</div><div class="value">' + num(data.risk_analytics.risk_credits_spent) + '</div></div>' +
        '</div>';
      renderTables();
    }
    async function load() {
      const status = document.getElementById('status');
      const app = document.getElementById('app');
      status.className = 'loading';
      status.textContent = '正在加载真实数据库数据...';
      app.hidden = true;
      const params = new URLSearchParams({
        range: document.getElementById('range').value,
        sort: document.getElementById('sort').value,
        include_internal: document.getElementById('includeInternal').checked ? 'true' : 'false',
      });
      try {
        const res = await fetch('/api/analytics?' + params.toString(), { cache: 'no-store' });
        const payload = await res.json();
        if (!res.ok) throw new Error(payload.error || '加载失败');
        render(payload);
        status.textContent = '';
        app.hidden = false;
      } catch (error) {
        status.className = 'error';
        status.textContent = error.message;
      }
    }
    ['range', 'sort', 'includeInternal'].forEach((id) => document.getElementById(id).addEventListener('change', load));
    ['highIntentSearch', 'segmentSearch', 'segmentFilter', 'modelSearch', 'promptSearch', 'promptCategoryFilter', 'promptRiskFilter', 'promptStatusFilter'].forEach((id) => document.getElementById(id).addEventListener('input', renderTables));
    ['promptCategoryFilter', 'promptRiskFilter', 'promptStatusFilter'].forEach((id) => document.getElementById(id).addEventListener('change', renderTables));
    document.getElementById('refresh').addEventListener('click', load);
    document.addEventListener('click', (event) => {
      const assetButton = event.target.closest('.asset[data-asset-url]');
      if (assetButton) {
        openAssetModal(assetButton.dataset.assetType, assetButton.dataset.assetUrl, assetButton.dataset.assetTitle);
        return;
      }
      if (event.target.id === 'assetModal') closeAssetModal();
    });
    document.getElementById('assetModalClose').addEventListener('click', closeAssetModal);
    document.addEventListener('keydown', (event) => {
      if (event.key === 'Escape') closeAssetModal();
    });
    load();
  </script>
</body>
</html>`
}

const server = http.createServer(async (req, res) => {
  const parsed = parseUrl(req.url, true)

  try {
    if (!isAuthorized(req)) {
      authRequiredResponse(res)
      return
    }

    if (parsed.pathname === '/') {
      htmlResponse(res, pageHtml())
      return
    }

    if (parsed.pathname === '/api/analytics') {
      const data = await getAnalytics(parsed.query)
      jsonResponse(res, 200, data)
      return
    }

    jsonResponse(res, 404, { error: 'Not found' })
  } catch (error) {
    jsonResponse(res, 500, { error: error.message || 'Internal server error' })
  }
})

server.listen(PORT, () => {
  console.log(`PopcornAI analytics dashboard: http://localhost:${PORT}`)
})
