import { SELF } from 'cloudflare:test'
import { describe, expect, it } from 'vitest'

describe('SSO HTML localisation', () => {
  it('renders error page in English (en-GB) by default', async () => {
    const res = await SELF.fetch('https://example.com/identity/connect/authorize')
    expect(res.status).toBe(400)
    const html = await res.text()
    expect(html).toContain('<html lang="en-GB">')
    expect(html).toContain('Single sign-on failed')
    expect(html).toContain('line-height:1.6')
    expect(html).toContain('Noto Sans Thai')
  })

  it('renders error page in Thai when Accept-Language prefers th', async () => {
    const res = await SELF.fetch('https://example.com/identity/connect/authorize', {
      headers: { 'Accept-Language': 'th-TH,th;Q=0.9,en;q=0.5' },
    })
    expect(res.status).toBe(400)
    const html = await res.text()
    expect(html).toContain('<html lang="th">')
    expect(html).toContain('การลงชื่อเข้าใช้ครั้งเดียวล้มเหลว')
    expect(html).toContain('ไม่อนุญาตให้ใช้ไคลเอนต์หรือที่อยู่เปลี่ยนเส้นทางนี้')
    expect(html).not.toContain('The client or its redirect address is not allowed.')
    expect(html).toContain('line-height:1.6')
  })

  it('renders signed-out page in Thai and en-GB', async () => {
    const thRes = await SELF.fetch('https://example.com/sso/oidc-signedout', {
      headers: { 'Accept-Language': 'th' },
    })
    expect(thRes.status).toBe(200)
    const thHtml = await thRes.text()
    expect(thHtml).toContain('<html lang="th">')
    expect(thHtml).toContain('ออกจากระบบแล้ว')

    const enRes = await SELF.fetch('https://example.com/sso/oidc-signedout', {
      headers: { 'Accept-Language': 'en-GB,en;q=0.9,th;q=0.3' },
    })
    expect(enRes.status).toBe(200)
    const enHtml = await enRes.text()
    expect(enHtml).toContain('<html lang="en-GB">')
    expect(enHtml).toContain('Signed out')
  })
})
