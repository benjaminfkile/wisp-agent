import { describe, expect, it } from 'vitest'
import { deriveApiBase } from './api'

// Targeted unit test for the token-prefix derivation. This is the one piece of
// logic that must be right for the panel to reach the agent no matter what random
// path prefix the control server mounts it under.
describe('deriveApiBase', () => {
  it('appends /api under a token-prefixed directory URL', () => {
    expect(deriveApiBase('http://127.0.0.1:4600/AbC-123_tok/')).toBe(
      'http://127.0.0.1:4600/AbC-123_tok/api',
    )
  })

  it('resolves relative to the document directory when index.html is explicit', () => {
    expect(deriveApiBase('http://127.0.0.1:4600/AbC-123_tok/index.html')).toBe(
      'http://127.0.0.1:4600/AbC-123_tok/api',
    )
  })

  it('ignores query and hash', () => {
    expect(deriveApiBase('http://127.0.0.1:4600/tok/?x=1#/dash')).toBe(
      'http://127.0.0.1:4600/tok/api',
    )
  })

  it('works at the site root', () => {
    expect(deriveApiBase('http://127.0.0.1:4600/')).toBe(
      'http://127.0.0.1:4600/api',
    )
  })
})
