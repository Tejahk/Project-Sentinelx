const field = id => document.getElementById(id)
const bytes = value => new TextEncoder().encode(value)
const version = bytes('SX01')

async function crypt(input, encrypt) {
  const salt = encrypt ? crypto.getRandomValues(new Uint8Array(16)) : input.slice(4,20)
  const iv = encrypt ? crypto.getRandomValues(new Uint8Array(12)) : input.slice(20,32)
  const password = await crypto.subtle.importKey('raw', bytes(field('password').value),
    'PBKDF2', false, ['deriveKey'])
  const key = await crypto.subtle.deriveKey(
    {name:'PBKDF2', salt, iterations:600000, hash:'SHA-256'}, password,
    {name:'AES-GCM', length:256}, false, ['encrypt','decrypt'])
  const params = {name:'AES-GCM', iv, additionalData:version}
  if (encrypt) {
    const ciphertext = await crypto.subtle.encrypt(params, key, input)
    return new Blob([version, salt, iv, ciphertext], {type:'application/octet-stream'})
  }
  if (!version.every((b,i) => input[i] === b)) throw Error()
  return new Uint8Array(await crypto.subtle.decrypt(params, key, input.slice(32)))
}

async function requestRecovery(operation, body, guard) {
  const headers = {Authorization:'Bearer ' + field('operator').value,
    'X-Sentinel-Recovery':'1', 'Content-Type':'application/octet-stream'}
  if (guard) headers['X-Snapshot-Guard'] = guard
  const response = await fetch('/api/recovery/' + operation,
    {method:'POST', headers, body, redirect:'error', cache:'no-store'})
  if (!response.ok) {
    field('result').textContent = response.status === 409
      ? 'Database changed. Download a new safety copy.'
      : 'Recovery request rejected (HTTP ' + response.status + ').'
    return null
  }
  return response
}

async function readFile(id) {
  const file = field(id).files[0]
  if (!file || file.size > 16*1024*1024 + 80) throw Error()
  return crypt(new Uint8Array(await file.arrayBuffer()), false)
}

async function run(restore) {
  const result = field('result')
  if (!window.isSecureContext || !crypto.subtle || !field('operator').value ||
      field('password').value.length < 20) {
    result.textContent = 'Use HTTPS, an operator token and a password of at least 20 characters.'
    return
  }
  document.querySelector('main').inert = true
  result.textContent = 'Working…'
  try {
    if (restore) {
      const safety = await readFile('current')
      const target = await readFile('target')
      const guard = Array.from(safety.slice(0,32), b => b.toString(16).padStart(2,'0')).join('')
      if (!confirm('Replace all records and registrations with the selected backup?')) {
        result.textContent = 'Cancelled.'
        return
      }
      if (await requestRecovery('restore', target, guard)) result.textContent = 'Restore committed.'
    } else {
      const response = await requestRecovery('backup')
      if (!response) return
      const link = document.createElement('a')
      link.href = URL.createObjectURL(await crypt(await response.arrayBuffer(), true))
      link.download = 'sentinel-' + Date.now() + '.sx'
      link.click()
      setTimeout(() => URL.revokeObjectURL(link.href), 30000)
      result.textContent = 'Confirm the encrypted download completed before continuing.'
    }
  } catch {
    result.textContent = 'Check files, password and connection. Verify database state before retrying.'
  } finally {
    document.querySelector('main').inert = false
    field('operator').value = field('password').value = ''
  }
}
field('backup').onclick = () => run(false)
field('restore').onclick = () => run(true)
