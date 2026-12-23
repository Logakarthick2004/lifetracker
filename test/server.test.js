const test = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const { bootstrapScript, normalizeEmail, validEmail, validateData } = require('../server');

test('email addresses are normalized and validated', () => {
  assert.equal(normalizeEmail('  User@Example.com '), 'user@example.com');
  assert.equal(validEmail('user@example.com'), true);
  assert.equal(validEmail('not-an-email'), false);
  assert.equal(validEmail('x'.repeat(250) + '@example.com'), false);
});

test('account data accepts only bounded LifeTracker keys', () => {
  assert.equal(validateData({ lt_settings: { theme: 'dark' }, lt_habits: [] }), true);
  assert.equal(validateData({ lt_build: 123 }), false);
  assert.equal(validateData({ other_user_data: 'private' }), false);
  assert.equal(validateData({ 'lt_bad-key': 'value' }), false);
  assert.equal(validateData({ lt_settings: 'x'.repeat(2 * 1024 * 1024) }), false);
  assert.equal(validateData({ lt_settings: undefined }), false);
});

test('database bootstrap escapes script-closing content and applies the account name', () => {
  const script = bootstrapScript(
    { email: 'user@example.com', profile_name: 'Karthick' },
    { lt_settings: { theme: 'dark' }, lt_notes: '</script><script>alert(1)</script>' }
  );
  assert.equal((script.match(/<\/script>/g) || []).length, 1);
  assert.match(script, /\\u003c\/script>/);
  assert.match(script, /"profileName":"Karthick"/);
});

test('database bootstrap hydrates local storage and syncs subsequent writes', async () => {
  class TestStorage {
    values = new Map();
    get length() { return this.values.size; }
    key(index) { return [...this.values.keys()][index] ?? null; }
    getItem(key) { return this.values.get(String(key)) ?? null; }
    setItem(key, value) { this.values.set(String(key), String(value)); }
    removeItem(key) { this.values.delete(String(key)); }
    clear() { this.values.clear(); }
  }
  const storage = new TestStorage();
  storage.setItem('lt_previous_account', '"stale"');
  storage.setItem('lt_build', '123');
  const requests = [];
  const window = {
    localStorage: storage,
    dispatchEvent() {},
  };
  const document = { addEventListener() {} };
  const script = bootstrapScript({ email: 'user@example.com', profile_name: 'Karthick' }, {
    lt_settings: { profileName: 'Karthick' },
  });
  const source = script.slice(script.indexOf('>') + 1, script.lastIndexOf('</script>'));
  vm.runInNewContext(source, {
    Storage: TestStorage,
    window,
    document,
    Element: class {},
    CustomEvent: class {},
    TextEncoder,
    URL,
    location: { href: 'https://example.test/index.html' },
    fetch: async (url, options) => {
      requests.push({ url, options });
      return { ok: true };
    },
    console,
  });

  assert.equal(storage.getItem('lt_previous_account'), null);
  assert.equal(storage.getItem('lt_build'), '123');
  assert.equal(JSON.parse(storage.getItem('lt_settings')).profileName, 'Karthick');
  storage.setItem('lt_habits', JSON.stringify({ list: [] }));
  await window.LT_WAIT_SYNC();
  assert.equal(requests.length, 1);
  assert.equal(requests[0].url, '/api/data/key');
  assert.deepEqual(JSON.parse(requests[0].options.body), {
    key: 'lt_habits',
    value: { list: [] },
  });
});
