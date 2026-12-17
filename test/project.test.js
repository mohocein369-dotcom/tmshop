'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');

const root = path.join(__dirname, '..');

test('frontend JavaScript parses', () => {
  const html = fs.readFileSync(path.join(root, 'public', 'index.html'), 'utf8');
  const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/gi)];
  assert.ok(scripts.length > 0, 'frontend script exists');
  for (const match of scripts) new vm.Script(match[1]);
});

test('frontend uses server-issued guest identity and same-origin APIs', () => {
  const html = fs.readFileSync(path.join(root, 'public', 'index.html'), 'utf8');
  assert.match(html, /api\('session'\)/);
  assert.match(html, /api\('user\/me'\)/);
  assert.doesNotMatch(html, /localStorage\.setItem\('tm_uid'/);
  assert.match(html, /api\('telegram\/link'/);
});

test('PasarGuard provisioning is server-side and template-backed', () => {
  const server = fs.readFileSync(path.join(root, 'server.js'), 'utf8');
  assert.match(server, /X-Api-Key/);
  assert.match(server, /\/api\/user\/from_template/);
  assert.match(server, /user_template_id/);
  assert.match(server, /payment_status !== 'paid'/);
});

test('deployment and secret templates exist', () => {
  for (const file of ['Dockerfile', 'railway.json', '.env.example', 'README.md']) {
    assert.ok(fs.existsSync(path.join(root, file)), `${file} exists`);
  }
  const env = fs.readFileSync(path.join(root, '.env.example'), 'utf8');
  for (const key of ['DATABASE_URL', 'SESSION_SECRET', 'ADMIN_TOKEN_SECRET', 'ADMIN_PASSWORD', 'PASARGUARD_API_KEY']) {
    assert.match(env, new RegExp(`^${key}=`, 'm'));
  }
});
     
