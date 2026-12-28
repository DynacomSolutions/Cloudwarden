import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'

const LOCALES = join(import.meta.dirname, '..', 'web', 'apps', 'web', 'src', 'locales')
const read = (p) => JSON.parse(readFileSync(p, 'utf8'))
const en = read(join(LOCALES, 'en', 'messages.json'))
const enGb = read(join(LOCALES, 'en_GB', 'messages.json'))
const th = read(join(LOCALES, 'th', 'messages.json'))

function placeholders(entry) {
  return Object.keys(entry?.placeholders ?? {})
    .map((k) => k.toUpperCase())
    .sort()
}

function assertLocaleParity(localeName, catalog) {
  const enKeys = Object.keys(en)
  const missing = enKeys.filter((k) => !(k in catalog))
  assert.deepEqual(missing, [], `${localeName} is missing ${missing.length} keys`)

  for (const key of enKeys) {
    assert.ok(catalog[key].message?.trim(), `${localeName}.${key} has no message`)
    assert.deepEqual(
      placeholders(catalog[key]),
      placeholders(en[key]),
      `${localeName}.${key} placeholder mismatch`,
    )
    for (const name of Object.keys(en[key].placeholders ?? {})) {
      const token = `$${name.toUpperCase()}$`
      if (en[key].message.includes(token)) {
        assert.ok(catalog[key].message.includes(token), `${localeName}.${key} missing ${token}`)
      }
    }
  }
}

// Cloudwarden adds strings (instance admin, Secrets Manager) to the English catalogue only. The
// client's translation service falls back to English for any key a locale lacks, so other
// locales never render an empty label. These tests pin both halves of that arrangement.
test('the translation service falls back to the English catalogue', () => {
  const src = readFileSync(
    join(
      import.meta.dirname,
      '..',
      'web',
      'libs',
      'common',
      'src',
      'platform',
      'services',
      'translation.service.ts',
    ),
    'utf8',
  )
  assert.match(src, /this\.defaultMessages\[id\]/)
  assert.match(src, /loadMessages\(this\.defaultLocale, this\.defaultMessages\)/)
})

test('every Cloudwarden string has English text with matching placeholders', () => {
  const own = Object.keys(en).filter((k) => k.startsWith('cw'))
  assert.ok(own.length > 0)
  for (const key of own) {
    assert.ok(en[key].message?.trim(), `${key} has no English message`)
    for (const name of Object.keys(en[key].placeholders ?? {})) {
      assert.ok(en[key].message.includes(`$${name.toUpperCase()}$`), `${key} placeholder ${name}`)
    }
  }
})

test('en_GB has 100% key and placeholder parity with en', () => {
  assertLocaleParity('en_GB', enGb)
})

test('th has 100% key and placeholder parity with en and full Thai translation coverage', () => {
  assertLocaleParity('th', th)
  const enKeys = Object.keys(en)
  const thaiScript = /[\u0E00-\u0E7F]/
  const translatedCount = enKeys.filter((k) => thaiScript.test(th[k].message)).length
  const ratio = translatedCount / enKeys.length
  assert.ok(
    ratio >= 0.98,
    `th Thai script coverage ${(ratio * 100).toFixed(1)}% (${translatedCount}/${enKeys.length}) is below 98%`,
  )
  for (const key of enKeys) {
    assert.ok(!th[key].message.includes('\u2014'), `th.${key} contains an em dash`)
  }
})
