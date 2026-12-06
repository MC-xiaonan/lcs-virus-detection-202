// Small contract/lifecycle regression suite. Uses the compiler supplied by flarum-webpack-config.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const babel = require('@babel/core');
const path = require('node:path');
const babelOptions = require(path.join(path.dirname(require.resolve('flarum-webpack-config/package.json')), 'babel.config.cjs'));
const app = { session: { user: { isAdmin: () => false } }, forum: { attribute: () => '/api' }, setTitle() {} };
const mithril = (tag, attrs, ...children) => ({ tag: typeof tag === 'string' ? tag : 'component', attrs, children });
mithril.redraw = () => {};
const rendered = (vnode) => JSON.stringify(vnode);
let scheduled = null;
let cleared = 0;
function load(file) {
  const { code } = babel.transformSync(fs.readFileSync(file, 'utf8'), { ...babelOptions, filename: file, plugins: [...(babelOptions.plugins || []), require.resolve('@babel/plugin-transform-modules-commonjs')] });
  const exports = {};
  class Base { oninit() {} onremove() {} onbeforeupdate() { return true; } }
  vm.runInNewContext(code, {
    exports, module: { exports }, require: (name) => name.startsWith('flarum/') ? (name.endsWith('/app') ? app : Base) : require(name),
    m: mithril, FormData, Object, Number, Date,
    setTimeout: (callback, delay) => { scheduled = { callback, delay }; return 1; },
    clearTimeout: () => { scheduled = null; cleared++; },
  });
  return exports.default;
}
(async () => {
  const ScanPage = load('src/forum/ScanPage.js');
  const page = new ScanPage();
  Object.assign(page, { removed: false, selected: { id: 'a', status: 'pending' }, selectionVersion: 1, records: [], detailLoading: false, refreshing: false });
  page.schedulePoll();
  assert.equal(scheduled.delay, 20000);
  let refreshed = false;
  page.refresh = () => { refreshed = true; };
  scheduled.callback();
  assert.equal(refreshed, true);
  page.selected.status = 'done';
  page.schedulePoll();
  assert.equal(scheduled, null);
  page.selected.status = 'pending';
  page.schedulePoll();
  page.onremove({});
  assert.equal(scheduled, null);
  assert.equal(page.removed, true);
  assert.ok(cleared > 0);

  const submission = new ScanPage();
  Object.assign(submission, { config: { max_mb: 32 }, consent: true, method: 'hash', sha256: 'A'.repeat(64), removed: false });
  let request;
  submission.api = async (url, options) => { request = { url, options }; return { record: { id: 'uuid', status: 'done' } }; };
  submission.closeRecord = () => {};
  submission.acceptRecord = () => {};
  submission.loadHistory = () => {};
  await submission.submit({ preventDefault() {} });
  assert.equal(request.url, '/lcs-scans');
  assert.equal(request.options.body.sha256, 'a'.repeat(64));
  assert.equal(request.options.body.consent, true);
  assert.equal(request.options.body.public_consent, true);
  submission.consent = false;
  request = null;
  await submission.submit({ preventDefault() {} });
  assert.equal(request, null);
  submission.consent = true;
  submission.sha256 = 'invalid';
  await submission.submit({ preventDefault() {} });
  assert.equal(request, null);

  submission.method = 'file';
  submission.file = new Blob(['hello']);
  submission.file.name = 'sample.txt';
  await submission.submit({ preventDefault() {} });
  assert.ok(request.options.body instanceof FormData);
  assert.equal(request.options.body.get('consent'), '1');
  assert.equal(request.options.body.get('public_consent'), '1');
  assert.equal(request.options.headers['Content-Type'], undefined);
  assert.equal(request.options.serialize(request.options.body), request.options.body);

  // Public routes are usable before login, remain public after login, and never refresh.
  app.session.user = null;
  const publicPage = new ScanPage();
  const calls = [];
  publicPage.api = async (url, options) => {
    calls.push({ url, options });
    return url.includes('?') ? { records: [{ id: 'public-id', status: 'partial' }], has_more: true } : { record: { id: 'public-id', status: 'partial', file_name: 'untrusted.exe', sha256: 'b'.repeat(64), username: 'SHOULD_NOT_RENDER', user_id: 123, reports: [{ provider: 'test', error: 'PRIVATE_ERROR' }] } };
  };
  publicPage.oninit({});
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(calls[0].url, '/lcs-public-scans?page=1');
  assert.equal(calls.length, 1, 'guest initialization must not call private config/history');
  assert.equal(publicPage.publicHasMore, true);
  await publicPage.loadPublicHistory(2);
  assert.equal(calls.at(-1).url, '/lcs-public-scans?page=2');
  await publicPage.select(publicPage.publicRecords[0], true);
  assert.equal(calls.at(-1).url, '/lcs-public-scans/public-id');
  assert.equal(publicPage.selectedPublic, true);
  assert.equal(scheduled, null);
  const publicReport = rendered(publicPage.report());
  assert.ok(publicReport.includes('未经核实'));
  assert.ok(!publicReport.includes('SHOULD_NOT_RENDER'));
  assert.ok(!publicReport.includes('PRIVATE_ERROR'));
  assert.ok(!publicReport.includes('刷新报告'));
  assert.ok(!publicReport.includes('自动刷新'));
  const guestView = rendered(publicPage.view());
  assert.ok(guestView.indexOf('最近公开报告') < guestView.indexOf('提交检测'));
  app.session.user = { isAdmin: () => false };
  publicPage.onbeforeupdate({});
  assert.equal(publicPage.selectedPublic, true);
  assert.equal(publicPage.selected.id, 'public-id');
  await new Promise((resolve) => setImmediate(resolve));
  const beforeRefresh = calls.length;
  publicPage.selected.status = 'pending'; // Defensive guard even if a malformed endpoint returns pending.
  publicPage.schedulePoll();
  await publicPage.refresh();
  assert.equal(calls.length, beforeRefresh);
  assert.equal(scheduled, null);
  assert.ok(!rendered(publicPage.report()).includes('刷新报告'));
  app.session.user = null;
  publicPage.onbeforeupdate({});
  assert.equal(publicPage.selectedPublic, true);
  assert.equal(publicPage.selected.id, 'public-id');
  app.session.user = { isAdmin: () => false };
  await publicPage.select({ id: 'private-id' });
  assert.equal(calls.at(-1).url, '/lcs-scans/private-id');
  assert.equal(publicPage.selectedPublic, false);
  assert.ok(rendered(publicPage.report()).includes('刷新报告'));
  assert.ok(rendered(publicPage.view()).includes('公开 15 天'));

  // Logout invalidates an in-flight private configuration response.
  publicPage.loggedIn = true;
  let resolveConfig;
  publicPage.api = () => new Promise((resolve) => { resolveConfig = resolve; });
  const pendingConfig = publicPage.loadConfig();
  app.session.user = null;
  publicPage.onbeforeupdate({});
  resolveConfig({ max_mb: 999 });
  await pendingConfig;
  assert.equal(publicPage.config, null);
  app.session.user = { isAdmin: () => false };

  assert.match(fs.readFileSync('src/admin/index.js', 'utf8'), /app\.registry\.for\('mc-xiaonan-lcs-virus-detection-202'\)\.registerPage\(SettingsPage\)/);
  const builtAdmin = fs.readFileSync('dist/admin.js', 'utf8');
  assert.ok(builtAdmin.includes('.registry.for("mc-xiaonan-lcs-virus-detection-202").registerPage('), 'production admin must retain latest app.registry API');
  const builtForum = fs.readFileSync('dist/forum.js', 'utf8');
  assert.ok(builtForum.includes('lcs-public-scans'));
  assert.ok(builtForum.includes('public_consent'));

  const SettingsPage = load('src/admin/SettingsPage.js');
  const settings = new SettingsPage();
  Object.assign(settings, { settings: { mode: 'both', max_mb: 32, cache_hours: 24, vt_minute: 4, vt_day: 500, md_minute: 2, md_day: 45, user_day: 10, ip_day: 20 }, keys: { virustotal: '', metadefender: 'new-key' }, clearKeys: { virustotal: true, metadefender: false }, removed: false });
  settings.api = async (options) => { request = options; };
  settings.load = async () => {};
  await settings.save({ preventDefault() {} });
  assert.equal(request.body.keys.virustotal, null);
  assert.equal(request.body.keys.metadefender, 'new-key');
  assert.equal(settings.keys.metadefender, '');
  console.log('PASS: public guest list/pagination/detail endpoint, public-first rendering, login/logout selection preservation, no public refresh/poll/identity/errors, JSON+multipart public consent, private polling lifecycle, hash validation, multipart boundary, and admin key replacement/clearing.');
})().catch((error) => { console.error(error); process.exitCode = 1; });
