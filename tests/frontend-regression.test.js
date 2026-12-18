'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const html = fs.readFileSync(path.join(__dirname, '../app/www/index.html'), 'utf8');
const source = html.slice(html.indexOf('<script>') + '<script>'.length, html.lastIndexOf('</script>'));
const proxyBodySource = fs.readFileSync(path.join(__dirname, '../app/www/proxy-request-body.js'), 'utf8');

// Execute the application's actual top-level functions; only browser/network leaf
// dependencies are mocked. A column-zero declaration marks the next source block.
function applicationFunction(name) {
  const start = new RegExp(`^(?:async )?function ${name}\\(`, 'm').exec(source);
  assert.ok(start, `Missing application function: ${name}`);
  const rest = source.slice(start.index + start[0].length);
  const next = /^(?:(?:async )?function |(?:const|let) |document\.|window\.|init\(\);)/m.exec(rest);
  return source.slice(start.index, next ? start.index + start[0].length + next.index : source.length);
}

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
}
const response = (body, status = 200) => ({ ok: status >= 200 && status < 300, status, json: async () => body });
const flush = async () => { for (let i = 0; i < 200; i++) await Promise.resolve(); };

function harness(options = {}) {
  const nodes = new Map();
  const timers = new Map();
  const intervals = new Map();
  const requests = [];
  let nextTimer = 0;
  let bookmarkRenders = 0;
  const scripts = [];

  function element(initialId = '') {
    const listeners = new Map();
    const classes = new Set();
    let id = '';
    let markup = '';
    const node = {
      style: {}, children: [], attributes: {}, dataset: {}, value: '', textContent: '', disabled: false,
      markupWrites: 0, insertions: 0,
      classList: {
        add: (...names) => names.forEach((name) => classes.add(name)),
        remove: (...names) => names.forEach((name) => classes.delete(name)),
        contains: (name) => classes.has(name),
        toggle(name, force) {
          const active = force === undefined ? !classes.has(name) : Boolean(force);
          if (active) classes.add(name); else classes.delete(name);
          return active;
        }
      },
      appendChild(child) { child.parentNode = node; node.children.push(child); return child; },
      insertBefore(child, before) {
        node.insertions += 1;
        if (child.parentNode) child.parentNode.children = child.parentNode.children.filter((item) => item !== child);
        child.parentNode = node;
        const index = node.children.indexOf(before);
        node.children.splice(index < 0 ? node.children.length : index, 0, child);
        return child;
      },
      remove() {
        for (const child of [...node.children]) child.remove();
        if (nodes.get(id) === node) nodes.delete(id);
        if (node.parentNode) node.parentNode.children = node.parentNode.children.filter((child) => child !== node);
        node.removed = true;
      },
      setAttribute(name, value) { node.attributes[name] = String(value); },
      getAttribute(name) { return node.attributes[name] ?? null; },
      removeAttribute(name) { delete node.attributes[name]; },
      addEventListener(name, callback) {
        if (!listeners.has(name)) listeners.set(name, new Set());
        listeners.get(name).add(callback);
      },
      removeEventListener(name, callback) { listeners.get(name)?.delete(callback); },
      dispatch(name, details = {}) {
        const event = { target: node, preventDefault() {}, stopPropagation() {}, ...details };
        for (const callback of [...(listeners.get(name) || [])]) callback(event);
      },
      callbacks(name) { return [...(listeners.get(name) || [])]; },
      querySelector(selector) {
        if (selector.includes('.proxy-frame')) return node.children.find((child) => child.tagName === 'IFRAME') || null;
        return null;
      },
      querySelectorAll(selector) {
        if (selector === '.tab-item') return node.children.filter((child) => child.classList.contains('tab-item'));
        return [];
      },
      closest(selector) { return node.classList.contains(selector.slice(1)) ? node : null; },
      getBoundingClientRect() { return { left: 0, width: 100 }; },
      focus() {},
      blur() {},
      select() {}
    };
    Object.defineProperties(node, {
      id: {
        get: () => id,
        set(value) { if (id) nodes.delete(id); id = value; if (id) nodes.set(id, node); }
      },
      className: {
        get: () => [...classes].join(' '),
        set(value) { classes.clear(); String(value).split(/\s+/).filter(Boolean).forEach((name) => classes.add(name)); }
      },
      innerHTML: {
        get: () => markup,
        set(value) {
          for (const child of [...node.children]) child.remove();
          markup = value;
          node.markupWrites += 1;
          const iframe = /<iframe\b([^>]*)>/i.exec(value);
          if (iframe) {
            const frame = element();
            frame.tagName = 'IFRAME';
            frame.contentWindow = { open() {} };
            const documentListeners = new Map();
            frame.contentDocument = {
              title: '',
              listeners: documentListeners,
              addEventListener(name, callback, capture = false) {
                if (!documentListeners.has(name)) documentListeners.set(name, []);
                documentListeners.get(name).push({ callback, capture });
              }
            };
            for (const [, name, attrValue] of iframe[1].matchAll(/([\w-]+)="([^"]*)"/g)) {
              frame.attributes[name] = attrValue;
              if (name === 'id') frame.id = attrValue;
              if (name === 'src') frame.src = attrValue;
            }
            node.appendChild(frame);
          }
        }
      }
    });
    node.id = initialId;
    return node;
  }

  for (const id of ['authLockModal', 'authLockInput', 'authLockErr', 'authLockSubmitBtn',
    'diagModal', 'settingsModal', 'auroraSelectMenu', 'reloadBtn', 'pageRetryBtn', 'statusBar',
    'startupNotice', 'startupRetryBtn', 'viewportContainer', 'loadingBar', 'statusText',
    'urlInput', 'backBtn', 'forwardBtn', 'starBtn', 'omniboxLockBtn', 'engineBadge', 'menuEngineInfo',
    'diagCopyBtn', 'diagCopyStatus', 'privateNetworkProxyToggle', 'privateNetworkProxyStatus',
    'tabSleepMinutesSelect', 'tabSleepStatus', 'tabStrip', 'newTabBtn', 'body']) element(id);
  nodes.get('tabStrip').appendChild(nodes.get('newTabBtn'));
  const document = {
    title: 'Aurora', activeElement: null,
    body: null,
    execCommand: () => typeof options.execCommand === 'function' ? options.execCommand(document) : Boolean(options.execCommand),
    getElementById: (id) => nodes.get(id) || null,
    createElement(tag) { const node = element(); node.tagName = tag.toUpperCase(); return node; },
    querySelectorAll(selector) { return selector === '.tab-pane' ? [...nodes.values()].filter((node) => node.id.startsWith('pane-')) : []; },
    head: { appendChild(script) { scripts.push(script); if (options.autoLoadScripts !== false) queueMicrotask(() => script.onload?.()); } }
  };
  document.body = nodes.get('body');
  const context = vm.createContext({
    URL, TextEncoder, TextDecoder, AbortController, ArrayBuffer, Uint8Array, ReadableStream, document,
    location: { href: options.href || 'https://aurora.test/', origin: 'https://aurora.test', protocol: 'https:', host: 'aurora.test' },
    history: { replaceState(...args) { context.replacedUrl = args[2]; } },
    sessionStorage: options.storage || { getItem: () => null, setItem() {}, removeItem() {} },
    navigator: {}, window: { isSecureContext: true },
    console: { log() {}, warn() {} },
    setTimeout(callback, ms) { const id = ++nextTimer; timers.set(id, { callback, ms }); return id; },
    clearTimeout: (id) => timers.delete(id),
    setInterval(callback, ms) { const id = ++nextTimer; intervals.set(id, { callback, ms }); return id; },
    clearInterval: (id) => intervals.delete(id),
    fetch: async (url, init = {}) => {
      requests.push({ url, init });
      if (options.fetch) return options.fetch(url, init);
      if (url === '/api/auth/status') return response({ authRequired: false, authenticated: true });
      if (url === '/api/bookmarks' || url === '/api/history') return response([]);
      return response({});
    },
    applyTheme() {}, applyZoom() {}, resetFindState() {}, syncZoomIndicators() {}, updateHttpsSection() {},
    updateEngineBadge() {}, renderSidebarPanel() {}, installFramePopupGuards() {},
    showNotice(message) { context.lastNotice = message; },
    renderBookmarkBar() { bookmarkRenders++; },
    renderNewTabPage(pane, tabId) { pane.innerHTML = `newtab:${tabId}`; },
    buildProxySrc: async (target) => '/lite-proxy/' + encodeURIComponent(target),
    loadEpoxyModule: async () => ({ default: class EpoxyTransport {} })
  });
  const stateStart = source.indexOf('const SEARCH_ENGINES = ');
  vm.runInContext(source.slice(stateStart, source.indexOf('// Base64URL', stateStart)), context);
  context.state = vm.runInContext('state', context);
  context.state.startup.authenticated = options.authenticated !== false;
  vm.runInContext('let latestDiagnostics = []; let activeSelectTrigger = null;', context);
  vm.runInContext('const HOST_COLORS = ["#165DFF", "#00B42A"]; let draggingTabId = null; let renderedTabStripToken = null;', context);
  vm.runInContext(source.slice(source.indexOf("let auroraToken = ''"), source.indexOf('function authHeaders')), context);
  vm.runInContext('const scriptLoads = new Map(); const closedTabs = [];', context);
  const names = ['authHeaders', 'withToken', 'withTimeout', 'fetchJson', 'setStartupIssue', 'loadScriptTag',
    'isComposingKey', 'resolveSearch', 'resolveUserInput',
    'showDialog', 'hideDialog', 'handleDialogKey', 'closeAuroraSelectMenu', 'closeDiagnosticsModal',
    'stopTabLoading', 'showPageFailure',
    'bootScramjet', 'canUseScramjet', 'isIntranetUrl', 'syncFrameLocation', 'isCurrentNavigation', 'clearTabFrameWatch', 'disposeTabFrame',
    'normalizeNavigationUrl', 'recordVisit', 'commitTabUrl', 'acceptNavigation', 'closeTabs', 'reopenLastClosedTab', 'revealActiveTab',
    'watchTabFrame', 'navigateWithScramjet', 'navigateWithLite', 'createTab', 'closeTab', 'switchTab',
    'getActiveTab', 'navigateTab', 'moveInHistory', 'syncLoadingIndicator', 'showLoading', 'syncToolbarWithActiveTab',
    'loadBookmarks', 'findBookmarkForUrl', 'renderBookmarkViews', 'refreshAfterBookmarkChange', 'deleteBookmark',
    'openBookmarkModal', 'saveBookmark', 'bindSidebarRows', 'renderHistoryRows', 'clearHistory', 'removeHistoryEntry',
    'refreshHistoryCache', 'ensureAuthenticated', 'refreshNewTabPages',
    'safeBookmarkColor', 'tabFavHtml', 'colorForHost', 'faviconUrlFor', 'escapeHtml',
    'renderTabStrip', 'createTabItem', 'reorderTab', 'clearTabDrag',
    'clearTabSleepTimer', 'tabHasActiveMedia', 'sleepTab', 'wakeTab', 'toggleTabSleep', 'scheduleBackgroundTabSleep',
    'refreshBackgroundTabSleepTimers', 'updatePrivateNetworkProxyControl', 'togglePrivateNetworkProxy', 'setTabSleepMinutes',
    'writeSetting', 'setPreference', 'savePreference', 'applyPreference', 'syncPreferenceControls', 'setBookmarksBarVisible',
    'saveCertNames', 'updateAuthPassStatus', 'saveAuthPass', 'runDiagnostics', 'probeDiagnosticSocket',
    'loadStartupStatus', 'loadStartupSettings', 'init', 'onFrameNavigationMessage',
    'buildDiagnosticReport', 'copyDiagnosticText', 'copyDiagnostics'];
  for (const name of names) vm.runInContext(applicationFunction(name), context, { filename: `index.html:${name}` });

  function addTab(id, url = `https://${id}.test/`) {
    const tab = { id, title: id, url, history: [url], historyIndex: 0, navigationSeq: 0, loading: false, zoom: 1 };
    context.state.tabs.push(tab);
    const pane = element(`pane-${id}`);
    nodes.get('viewportContainer').appendChild(pane);
    context.state.activeTabId = id;
    return { tab, pane };
  }
  function fire(ms) {
    const due = [...timers].filter(([, timer]) => timer.ms === ms);
    for (const [id, timer] of due) { timers.delete(id); timer.callback(); }
  }
  return { context, state: context.state, nodes, timers, intervals, requests, scripts, addTab, fire,
    get bookmarkRenders() { return bookmarkRenders; } };
}

function installKernel(h, options = {}) {
  const worker = { postMessage() {} };
  h.context.navigator.serviceWorker = {
    controller: worker,
    register: async () => ({ active: worker }),
    ready: Promise.resolve({ active: worker }),
    addEventListener() {}, removeEventListener() {},
    ...options.serviceWorker
  };
  h.context.$scramjetController = { Controller: class Controller {
    wait() { return options.wait ? options.wait() : Promise.resolve(); }
    destroy() { h.controllerDestroyed = (h.controllerDestroyed || 0) + 1; }
  } };
}

// Mirrors the public 0.1.0 implementation: createFrame pushes a Frame with
// controller/element/plugins into controller.frames; Frame has no destroy().
// https://unpkg.com/@mercuryworkshop/scramjet-controller@0.1.0/src/index.ts
function installFrameRegistry(h) {
  h.context.$scramjetUtils = { UrlWatcherPlugin: class UrlWatcherPlugin {
    constructor(callback) { this.onUrlChange = callback; }
  } };
  const controller = { frames: [], createFrame(element, options = {}) {
    const frame = { controller: this, element, options, plugins: options.plugins || [],
      go(url) { element.src = '/scramjet/' + encodeURIComponent(url); } };
    this.frames.push(frame);
    return frame;
  } };
  h.state.sj.ready = true;
  h.state.sj.controller = controller;
  return controller;
}

test('private-network setting control reflects runtime state and sends the persisted toggle', async () => {
  let body;
  const h = harness({ fetch: async (url, init = {}) => {
    if (url === '/api/settings' && init.method === 'PUT') {
      body = JSON.parse(init.body);
      return response({ allowPrivateNetworkProxy: true, privateNetworkProxyLocked: false });
    }
    return response({});
  } });
  h.context.updatePrivateNetworkProxyControl();
  assert.equal(h.nodes.get('privateNetworkProxyToggle').textContent, '已关闭');
  await h.context.togglePrivateNetworkProxy();
  assert.deepEqual(body, { allowPrivateNetworkProxy: true });
  assert.equal(h.state.privateNetworkProxy, true);
  assert.equal(h.nodes.get('privateNetworkProxyToggle').getAttribute('aria-checked'), 'true');
});

test('rapid sleep choices serialize writes, keep the latest timer and roll back to the last saved value', async () => {
  const first = deferred();
  const last = deferred();
  const h = harness({ fetch: (url, init) => {
    const minutes = JSON.parse(init.body).autoSleepMinutes;
    return minutes === 15 ? first.promise : last.promise;
  } });
  h.addTab('background');
  h.addTab('active');
  const select = h.nodes.get('tabSleepMinutesSelect');
  const saving = h.context.setTabSleepMinutes('15');
  h.context.setTabSleepMinutes('30');
  h.context.setTabSleepMinutes('60');
  assert.equal(h.requests.length, 1);
  first.resolve(response({ autoSleepMinutes: 15, theme: 'dark' }));
  await flush();
  assert.deepEqual(h.requests.map(({ init }) => JSON.parse(init.body).autoSleepMinutes), [15, 60]);
  assert.equal(select.value, '60');
  assert.equal(h.state.settings.theme, 'system');
  assert.equal(h.timers.get(h.state.tabs[0].sleepTimer).ms, 60 * 60_000);
  last.resolve(response({}, 500));
  await saving;
  assert.equal(h.state.settings.autoSleepMinutes, 15);
  assert.equal(select.value, '15');
  assert.equal(h.timers.get(h.state.tabs[0].sleepTimer).ms, 15 * 60_000);
  assert.match(h.nodes.get('tabSleepStatus').textContent, /保存失败/);
});

test('startup settings cannot overwrite local saves or pending choices, and independent writes ignore stale fields', async () => {
  const startup = deferred();
  const engine = deferred();
  const h = harness({ fetch: (url, init) => {
    if (init.method !== 'PUT') return startup.promise;
    const patch = JSON.parse(init.body);
    if (patch.searchEngine) return engine.promise;
    return response({ theme: 'dark', searchEngine: 'bing', showBookmarksBar: false, ...patch });
  } });
  const loading = h.context.loadStartupSettings();
  const saving = h.context.setPreference('searchEngine', 'google');
  await h.context.setPreference('theme', 'dark');
  await h.context.setBookmarksBarVisible(false);
  await h.context.togglePrivateNetworkProxy();
  startup.resolve(response({ theme: 'light', searchEngine: 'baidu', showBookmarksBar: true, allowPrivateNetworkProxy: false }));
  await loading;
  assert.equal(h.state.settings.theme, 'dark');
  assert.equal(h.state.settings.showBookmarksBar, false);
  assert.equal(h.state.privateNetworkProxy, true);
  assert.equal(h.state.settings.searchEngine, 'google');
  engine.resolve(response({}, 500));
  await saving;
  assert.equal(h.state.settings.searchEngine, 'baidu');
  assert.match(h.context.lastNotice, /保存失败/);
});

test('failed settings submissions restore the switch, keep edited fields and allow retry', async () => {
  const h = harness({ fetch: async () => response({}, 500) });
  for (const id of ['certNamesInput', 'saveCertNamesBtn', 'authPassInput', 'authPassStatus', 'saveAuthPassBtn']) {
    h.context.document.createElement('div').id = id;
  }
  h.nodes.get('certNamesInput').value = 'example.test';
  h.nodes.get('authPassInput').value = 'draft-pass';
  const saves = [h.context.togglePrivateNetworkProxy, h.context.saveCertNames, h.context.saveAuthPass];
  await Promise.all(saves.flatMap(save => [save(), save()]));
  assert.equal(h.requests.length, 3);
  assert.equal(h.nodes.get('privateNetworkProxyToggle').textContent, '已关闭');
  assert.equal(h.nodes.get('privateNetworkProxyToggle').getAttribute('aria-checked'), 'false');
  for (const id of ['privateNetworkProxyToggle', 'saveCertNamesBtn', 'saveAuthPassBtn']) assert.equal(h.nodes.get(id).disabled, false);
  assert.equal(h.nodes.get('certNamesInput').value, 'example.test');
  assert.equal(h.state.settings.certNames, undefined);
  assert.equal(h.nodes.get('authPassInput').value, 'draft-pass');
  await h.context.setBookmarksBarVisible(false);
  assert.equal(h.state.settings.showBookmarksBar, true);
  await h.context.setPreference('theme', 'dark');
  assert.equal(h.state.settings.theme, 'system');
});

test('diagnostic retry supersedes late results and closes outstanding probes on cancellation and timeout', async () => {
  const first = deferred();
  const h = harness({ fetch: () => h.requests.length === 1 ? first.promise : response({}, 200) });
  const body = h.context.document.createElement('div');
  body.id = 'diagBody';
  const sockets = [];
  h.context.WebSocket = class {
    constructor() { sockets.push(this); }
    close() { this.closed = true; }
  };
  const stale = h.context.runDiagnostics();
  const pending = h.context.runDiagnostics();
  await flush();
  assert.equal(h.requests[0].init.signal.aborted, true);
  const latest = h.context.runDiagnostics();
  await pending;
  await flush();
  assert.equal(sockets[0].closed, true);
  sockets[1].onopen();
  await latest;
  first.resolve(response({}, 503));
  await stale;
  assert.equal(sockets.length, 2);
  assert.doesNotMatch(body.innerHTML, /503/);
  assert.match(body.innerHTML, /握手成功/);
  assert.equal(vm.runInContext('latestDiagnostics[2].status', h.context), 200);
  h.context.fetch = () => new Promise(() => {});
  const stalled = h.context.runDiagnostics();
  h.fire(5000);
  await flush();
  h.fire(3500);
  await stalled;
  assert.match(body.innerHTML, /HTTPS 连接超时/);
  assert.match(body.innerHTML, /WebSocket 连接超时/);
  assert.equal(sockets[2].closed, true);
  assert.equal(h.timers.size, 0);
});

test('manual and timed tab sleep release background frames and restore on activation', async () => {
  const h = harness();
  const a = h.addTab('a');
  a.pane.innerHTML = '<iframe class="proxy-frame" id="frame-a"></iframe>';
  a.pane.children[0].contentDocument.querySelectorAll = () => [];
  const b = h.addTab('b');
  b.pane.innerHTML = '<iframe class="proxy-frame" id="frame-b"></iframe>';
  b.pane.children[0].contentDocument.querySelectorAll = () => [];
  assert.equal(h.context.sleepTab('a', true), true);
  assert.equal(a.tab.sleeping, true);
  assert.match(a.pane.innerHTML, /tab-sleep-message/);
  h.context.switchTab('a');
  await flush();
  assert.equal(a.tab.sleeping, false);
  assert.equal(a.pane.children[0].tagName, 'IFRAME');

  h.state.settings.autoSleepMinutes = 15;
  const c = h.addTab('c');
  c.pane.innerHTML = '<iframe class="proxy-frame" id="frame-c"></iframe>';
  c.pane.children[0].contentDocument.querySelectorAll = () => [];
  h.context.switchTab('b');
  h.context.switchTab('c');
  h.fire(15 * 60 * 1000);
  assert.equal(h.state.tabs.find((tab) => tab.id === 'b').sleeping, true);
});

test('visible tab sleep action sleeps a background tab and restores it on the wake action', async () => {
  const h = harness();
  const a = h.addTab('a');
  a.pane.innerHTML = '<iframe class="proxy-frame" id="frame-a"></iframe>';
  h.addTab('b');

  h.context.renderTabStrip();
  const item = h.nodes.get('tabStrip').children[0];
  const button = h.context.document.createElement('button');
  button.className = 'tab-sleep-btn';
  assert.match(item.innerHTML, /class="tab-sleep-btn"/);
  item.dispatch('click', { target: button });
  assert.equal(a.tab.sleeping, true);
  assert.equal(h.state.activeTabId, 'b');
  assert.match(item.innerHTML, /恢复标签页/);
  item.dispatch('click', { target: button });
  await flush();
  assert.equal(h.state.activeTabId, 'a');
  assert.equal(a.tab.sleeping, false);
});

test('automatic sleep checks playing media again after another idle period and skips the active tab', () => {
  const h = harness();
  const a = h.addTab('a');
  a.pane.innerHTML = '<iframe class="proxy-frame" id="frame-a"></iframe>';
  const media = { paused: false, ended: false };
  a.pane.children[0].contentDocument.querySelectorAll = () => [media];
  h.addTab('b');
  assert.equal(h.context.sleepTab('b', false), false);
  h.state.settings.autoSleepMinutes = 15;
  h.context.refreshBackgroundTabSleepTimers();
  h.fire(15 * 60_000);
  assert.equal(a.tab.sleeping, undefined);
  media.paused = true;
  h.fire(15 * 60_000);
  assert.equal(a.tab.sleeping, true);
});

test('closing multiple tabs switches directly to the survivor without waking a discarded tab', () => {
  const h = harness();
  h.addTab('active');
  const sleeping = h.addTab('sleeping');
  sleeping.pane.innerHTML = '<iframe class="proxy-frame" id="frame-sleeping"></iframe>';
  const kept = h.addTab('kept');
  assert.equal(h.context.sleepTab('sleeping', true), true);
  h.context.switchTab('active');
  h.context.closeTabs(tab => tab !== kept.tab);
  assert.equal(h.state.tabs.length, 1);
  assert.equal(h.context.getActiveTab(), kept.tab);
  assert.equal(sleeping.tab.sleeping, true);
  assert.equal(sleeping.pane.removed, true);
});

test('reopening a closed tab preserves zoom, the current history position and the forward path', async () => {
  const h = harness();
  h.addTab('kept');
  const { tab } = h.addTab('a', 'fn://newtab');
  await h.context.navigateTab('a', 'first.test');
  await h.context.navigateTab('a', 'second.test');
  await h.context.moveInHistory(-1);
  tab.zoom = 1.25;
  h.context.closeTab('a');
  h.context.reopenLastClosedTab();
  await flush();
  const restored = h.context.getActiveTab();
  assert.equal(restored.zoom, 1.25);
  assert.deepEqual(Array.from(restored.history), ['fn://newtab', 'https://first.test/', 'https://second.test/']);
  assert.equal(restored.historyIndex, 1);
  assert.equal(restored.url, 'https://first.test/');
  assert.equal(h.nodes.get('forwardBtn').disabled, false);
  await h.context.moveInHistory(1);
  assert.equal(restored.url, 'https://second.test/');
  assert.equal(h.nodes.get('forwardBtn').disabled, true);
});

test('complete inline application script parses', () => {
  assert.doesNotThrow(() => new vm.Script(source));
});

test('shared proxy body buffering counts encoded text, limits streams and rejects unknown body sizes', async () => {
  const ctx = vm.createContext({ URLSearchParams, TextEncoder, Uint8Array, ArrayBuffer, ReadableStream, Blob });
  vm.runInContext(proxyBodySource, ctx);

  const accepted = await ctx.bufferProxyRequestBody(new ReadableStream({
    start(controller) { controller.enqueue(new Uint8Array([1, 2, 3])); controller.close(); }
  }), 3);
  assert.deepEqual(Array.from(new Uint8Array(accepted)), [1, 2, 3]);
  const text = await ctx.bufferProxyRequestBody('你', 3);
  assert.equal(text, '你');
  await assert.rejects(ctx.bufferProxyRequestBody('你', 2), { code: 'REQUEST_BODY_TOO_LARGE' });
  const params = new URLSearchParams({ q: '你' });
  const encodedSize = new TextEncoder().encode(params.toString()).byteLength;
  assert.strictEqual(await ctx.bufferProxyRequestBody(params, encodedSize), params);
  assert.strictEqual(await ctx.bufferProxyRequestBody(new Blob(['post body']), 9).then(async body => new Blob([body]).text()), 'post body');
  await assert.rejects(ctx.bufferProxyRequestBody({}, 10), { code: 'UNSUPPORTED_REQUEST_BODY' });

  let cancelled = false;
  const oversized = new ReadableStream({
    start(controller) { controller.enqueue(new Uint8Array([1, 2, 3, 4])); },
    cancel() { cancelled = true; }
  });
  await assert.rejects(ctx.bufferProxyRequestBody(oversized, 3), { code: 'REQUEST_BODY_TOO_LARGE' });
  assert.equal(cancelled, true);
  assert.equal(oversized.locked, false);
});

test('bookmark colors accept only six-digit hex values', async () => {
  const h = harness();
  for (const name of ['renderBookmarkBar', 'getHeroEngineMeta', 'formatHeroDate', 'renderNewTabPage', 'renderSidebarPanel']) {
    vm.runInContext(applicationFunction(name), h.context);
  }
  for (const id of ['bookmarkBar', 'sidebarBody', 'heroInput-home', 'heroGo-home', 'heroEngineBtn-home', 'heroEngineMenu-home']) {
    h.context.document.createElement('div').id = id;
  }
  const { pane } = h.addTab('home', 'fn://newtab');
  h.state.bookmarks = [
    { id: 'old', title: 'Legacy', url: 'https://old.test/', color: '#fff" data-legacy-color="invalid' },
    { id: 'valid', title: 'Valid', url: 'https://valid.test/', color: '#aBc123' },
    { id: 'named', title: 'Named', url: 'https://named.test/', color: 'red' }
  ];
  h.state.ui.sidebarPanel = 'bookmarks';
  h.context.renderBookmarkBar();
  h.context.renderNewTabPage(pane, 'home');
  await h.context.renderSidebarPanel();

  const views = {
    bar: h.nodes.get('bookmarkBar').children.map((chip) => chip.innerHTML).join(''),
    home: pane.innerHTML,
    sidebar: h.nodes.get('sidebarBody').innerHTML
  };
  for (const [view, markup] of Object.entries(views)) {
    const colors = Array.from(markup.matchAll(/class="(?:bm-dot|site-avatar)" style="background:([^"]+)"/g), (match) => match[1]);
    assert.deepEqual(colors, ['#165DFF', '#aBc123', '#165DFF'], view);
    assert.doesNotMatch(markup, /data-legacy-color/, view);
  }
});

test('a delayed home bookmark deletion preserves a new navigation and ignores stale bookmark reads', async () => {
  const initialRead = deferred();
  const deleting = deferred();
  const h = harness({ fetch(url, init) {
    if (init.method === 'DELETE') return deleting.promise;
    if (url === '/api/bookmarks' && h.requests.length === 1) return initialRead.promise;
    return response([]);
  } });
  const stale = h.context.loadBookmarks();
  for (const name of ['getHeroEngineMeta', 'formatHeroDate', 'renderNewTabPage']) {
    vm.runInContext(applicationFunction(name), h.context);
  }
  for (const id of ['heroInput-home', 'heroGo-home', 'heroEngineBtn-home', 'heroEngineMenu-home']) {
    h.context.document.createElement('div').id = id;
  }
  const { pane } = h.addTab('home', 'fn://newtab');
  const button = h.context.document.createElement('button');
  button.setAttribute('data-id', 'old');
  pane.querySelectorAll = selector => selector === '.site-del' ? [button] : [];
  const old = { id: 'old', title: 'Example', url: 'https://example.test' };
  h.state.bookmarks = [old];
  assert.equal(h.context.findBookmarkForUrl('https://example.test/'), old);
  h.context.renderNewTabPage(pane, 'home');
  const remove = button.onclick({ stopPropagation() {} });
  await h.context.deleteBookmark('old');
  assert.equal(h.requests.filter(req => req.init.method === 'DELETE').length, 1);
  await h.context.navigateTab('home', 'https://new.test/');
  const frame = pane.querySelector('.proxy-frame');
  assert.ok(frame);
  deleting.resolve(response({ ok: true }));
  await remove;
  initialRead.resolve(response([old]));
  await stale;
  assert.equal(pane.querySelector('.proxy-frame'), frame);
  assert.equal(h.state.bookmarks.length, 0);
});

test('saving a bookmark once keeps failed edits and never closes a subsequently opened form', async () => {
  const first = deferred();
  const retry = deferred();
  const h = harness({ fetch(url, init) {
    if (init.method === 'POST') return h.requests.length === 1 ? first.promise : retry.promise;
    return response({}, 503);
  } });
  for (const id of ['bookmarkModal', 'bmTitleInput', 'bmUrlInput', 'bmCatInput', 'bookmarkError', 'saveBmBtn']) {
    h.context.document.createElement('div').id = id;
  }
  h.context.openBookmarkModal('Example', 'https://example.test');
  const saving = h.context.saveBookmark();
  assert.equal(h.nodes.get('saveBmBtn').disabled, true);
  await h.context.saveBookmark();
  assert.equal(h.requests.length, 1);
  first.resolve(response({}, 500));
  await saving;
  assert.equal(h.nodes.get('saveBmBtn').disabled, false);
  assert.equal(h.nodes.get('bookmarkModal').classList.contains('open'), true);
  assert.equal(h.nodes.get('bmUrlInput').value, 'https://example.test');
  assert.match(h.nodes.get('bookmarkError').textContent, /保存书签失败/);
  const retried = h.context.saveBookmark();
  h.context.hideDialog('bookmarkModal');
  h.context.openBookmarkModal('Other', 'https://other.test/');
  retry.resolve(response({ id: 'one', url: 'https://example.test', title: 'Example' }, 201));
  await retried;
  assert.equal(h.nodes.get('bookmarkModal').classList.contains('open'), true);
  assert.equal(h.nodes.get('bmTitleInput').value, 'Other');
  assert.equal(h.state.bookmarks[0].id, 'one');
  assert.match(h.context.lastNotice, /已保存/);
});

test('history deletion and confirmed clear ignore stale reads and preserve entries on failure', async () => {
  const read = deferred();
  const removing = deferred();
  const h = omniboxHarness({ fetch(url, init) {
    if (init.method !== 'DELETE') return read.promise;
    if (url === '/api/history/entry') return removing.promise;
    return response({}, h.requests.length === 3 ? 503 : 200);
  } });
  const items = [{ title: 'A', url: 'https://a.test' }, { title: 'B', url: 'https://b.test/' },
    { title: 'A again', url: 'https://a.test/' }];
  h.state.historyCache = items;
  const stale = h.context.refreshHistoryCache();
  const deleted = h.context.removeHistoryEntry(items[0].url);
  assert.equal(await h.context.removeHistoryEntry(items[2].url), false);
  assert.equal(h.requests.length, 2);
  assert.deepEqual(JSON.parse(h.requests[1].init.body), { url: items[0].url });
  removing.resolve(response({ ok: true }));
  assert.equal(await deleted, true);
  const clear = h.context.document.createElement('button');
  clear.id = 'sideClearHistory';
  h.context.window.confirm = () => false;
  await h.context.clearHistory();
  assert.equal(h.requests.length, 2);
  h.context.window.confirm = () => true;
  await h.context.clearHistory();
  assert.equal(clear.disabled, false);
  assert.deepEqual(h.state.historyCache, [items[1]]);
  assert.match(h.context.lastNotice, /清空浏览记录失败/);
  await h.context.clearHistory();
  read.resolve(response(items));
  await stale;
  assert.equal(h.state.historyCache.length, 0);
});

test('renderTabStrip preserves tab nodes and listeners across status updates', () => {
  const h = harness();
  const iconRequests = [];
  h.context.faviconUrlFor = (url) => { iconRequests.push(url); return null; };
  h.addTab('a', 'https://a.test/');
  h.addTab('b', 'https://b.test/');
  h.context.renderTabStrip();

  const strip = h.nodes.get('tabStrip');
  const initialItems = strip.querySelectorAll('.tab-item');
  const initialWrites = initialItems.map((item) => item.markupWrites);
  const initialListeners = initialItems.map((item) => item.callbacks('click').length);
  assert.equal(initialItems.length, 2);
  assert.equal(strip.insertions, 2);

  h.context.renderTabStrip();
  const updatedItems = strip.querySelectorAll('.tab-item');
  assert.strictEqual(updatedItems[0], initialItems[0]);
  assert.strictEqual(updatedItems[1], initialItems[1]);
  assert.deepEqual(updatedItems.map((item) => item.markupWrites), initialWrites);
  assert.deepEqual(updatedItems.map((item) => item.callbacks('click').length), initialListeners);
  assert.equal(strip.insertions, 2);
  assert.deepEqual(iconRequests, ['https://a.test/', 'https://b.test/']);

  h.state.tabs[0].title = 'Updated title';
  h.context.renderTabStrip();
  assert.strictEqual(strip.querySelectorAll('.tab-item')[0], initialItems[0]);
  assert.equal(initialItems[0].markupWrites, initialWrites[0] + 1);
  assert.equal(initialItems[1].markupWrites, initialWrites[1]);
  assert.equal(strip.insertions, 2);
  assert.deepEqual(iconRequests, ['https://a.test/', 'https://b.test/', 'https://a.test/']);
});

test('renderTabStrip refreshes favicon URLs when the access token changes', () => {
  const h = harness();
  const iconRequests = [];
  h.context.faviconUrlFor = (url) => {
    const tokenizedUrl = h.context.withToken(url);
    iconRequests.push(tokenizedUrl);
    return tokenizedUrl;
  };
  vm.runInContext("auroraToken = 'first-token'", h.context);
  h.addTab('a', 'https://a.test/');
  h.context.renderTabStrip();

  const item = h.nodes.get('tabStrip').querySelectorAll('.tab-item')[0];
  const firstMarkupWrites = item.markupWrites;
  assert.deepEqual(iconRequests, ['https://a.test/?_aurora_token=first-token']);

  vm.runInContext("auroraToken = 'second-token'", h.context);
  h.context.renderTabStrip();

  assert.strictEqual(h.nodes.get('tabStrip').querySelectorAll('.tab-item')[0], item);
  assert.equal(item.markupWrites, firstMarkupWrites + 1);
  assert.deepEqual(iconRequests, [
    'https://a.test/?_aurora_token=first-token',
    'https://a.test/?_aurora_token=second-token'
  ]);
});

test('tab clicks, drag and close still target reused nodes after an update', () => {
  const h = harness();
  const strip = h.nodes.get('tabStrip');
  const newButton = h.nodes.get('newTabBtn');
  h.addTab('a');
  h.addTab('b');
  h.context.renderTabStrip();
  const [a, b] = strip.querySelectorAll('.tab-item');
  const addedId = h.context.createTab();
  const added = strip.children[2];
  assert.equal(added.dataset.tabId, addedId);
  assert.equal(strip.insertions, 3);

  h.context.showLoading(true, 'b');
  b.dispatch('click');
  assert.equal(h.state.activeTabId, 'b');
  assert.equal(b.classList.contains('active'), true);
  assert.equal(strip.insertions, 3);

  added.dispatch('dragstart');
  a.dispatch('dragover', { clientX: 10 });
  h.context.showLoading(false, 'b');
  assert.equal(added.classList.contains('dragging'), true);
  assert.equal(a.classList.contains('drop-before'), true);
  a.dispatch('drop', { clientX: 10 });
  assert.deepEqual(strip.children, [added, a, b, newButton]);
  assert.deepEqual(Array.from(h.state.tabs, (tab) => tab.id), [addedId, 'a', 'b']);
  assert.equal(strip.insertions, 4);
  assert.equal(added.classList.contains('dragging'), false);
  assert.equal(a.classList.contains('drop-before'), false);

  a.dispatch('dragstart');
  b.dispatch('dragover', { clientX: 90 });
  a.dispatch('dragend');
  assert.equal(b.classList.contains('drop-after'), false);
  assert.deepEqual(strip.children, [added, a, b, newButton]);

  const close = h.context.document.createElement('button');
  close.className = 'tab-close';
  a.dispatch('click', { target: close });
  assert.equal(h.state.activeTabId, 'b');
  assert.equal(h.nodes.has('pane-a'), false);
  assert.deepEqual(strip.children, [added, b, newButton]);
  b.dispatch('auxclick', { button: 1 });
  assert.equal(h.state.activeTabId, addedId);
  assert.deepEqual(strip.children, [added, newButton]);
  assert.equal(strip.insertions, 4);
});

test('diagnostic export uses an allowlist and omits URLs, host details and browser identifiers', () => {
  const h = harness();
  const report = h.context.buildDiagnosticReport([
    { key: 'ctx', ok: true, detail: 'https://private.example/path?token=secret', origin: 'https://192.168.1.8' },
    { key: 'sw', ok: false, detail: 'Cookie: private-cookie' },
    { key: 'tls', ok: true, status: 204, detail: 'https://192.168.1.8:18921/healthz' },
    { key: 'ws', ok: null, detail: 'AUTH_TOKEN=secret', userAgent: 'Private full browser UA' }
  ]);

  assert.match(report, /安全上下文: 正常/);
  assert.match(report, /Service Worker: 异常/);
  assert.match(report, /HTTPS 入口: 正常 \(HTTP 204\)/);
  assert.match(report, /Wisp WebSocket: 检测中/);
  for (const privateValue of ['private.example', '192.168.1.8', 'secret', 'private-cookie', 'Private full browser UA', '/healthz']) {
    assert.equal(report.includes(privateValue), false, `Diagnostic export leaked ${privateValue}`);
  }
  assert.match(report, /不会自动上传/);
});

test('diagnostic copy supports the clipboard API and legacy fallback, then reports the result', async () => {
  let legacyCopiedText = '';
  const h = harness({ execCommand(document) {
    legacyCopiedText = document.body.children.find((child) => child.tagName === 'TEXTAREA')?.value || '';
    return Boolean(legacyCopiedText);
  } });
  let copiedText = '';
  h.context.navigator.clipboard = { async writeText(text) { copiedText = text; } };
  assert.equal(await h.context.copyDiagnosticText('safe summary'), true);
  assert.equal(copiedText, 'safe summary');

  delete h.context.navigator.clipboard;
  assert.equal(await h.context.copyDiagnosticText('legacy summary'), true);
  assert.equal(legacyCopiedText, 'legacy summary');
  assert.equal(h.nodes.get('body').children.length, 0);

  h.context.navigator.clipboard = { async writeText(text) { copiedText = text; } };
  h.context.testDiagnosticData = [{ key: 'ctx', ok: true }];
  vm.runInContext('latestDiagnostics = testDiagnosticData', h.context);
  await h.context.copyDiagnostics();
  assert.equal(h.nodes.get('diagCopyStatus').textContent, '已复制');
  assert.match(copiedText, /安全上下文: 正常/);

  h.context.navigator.clipboard = undefined;
  h.context.document.execCommand = () => false;
  await h.context.copyDiagnostics();
  assert.equal(h.nodes.get('diagCopyStatus').textContent, '复制失败，请检查浏览器权限');
});

test('frame popup links open Aurora tabs across click phases while downloads stay native', () => {
  const h = harness();
  const listeners = new Map();
  const opened = [];
  const frameWindow = { open() {} };
  const frameDocument = { addEventListener(name, callback, capture = false) {
    if (!listeners.has(name)) listeners.set(name, []);
    listeners.get(name).push({ callback, capture });
  } };
  h.context.openTabFromFramePopup = (url) => opened.push(url);
  vm.runInContext(applicationFunction('installFramePopupGuards'), h.context);
  h.context.installFramePopupGuards({ contentWindow: frameWindow, contentDocument: frameDocument });
  assert.equal(frameWindow.__auroraOpenWrapped, true);
  assert.equal(listeners.get('click').length, 2);
  assert.equal(listeners.get('auxclick').length, 2);

  function followLink({ download = false, target = '_blank', type = 'click', button = 0,
    ctrlKey = false, metaKey = false, targetAfterCapture = null } = {}) {
    let prevented = false;
    let stopped = false;
    let targetAttr = target;
    const anchor = {
      href: 'https://files.test/report.pdf',
      getAttribute(name) { return name === 'href' ? '/report.pdf' : name === 'target' ? targetAttr : ''; },
      hasAttribute(name) { return name === 'download' && download; }
    };
    const event = {
      type, button, ctrlKey, metaKey,
      target: { closest: () => anchor },
      preventDefault() { prevented = true; },
      stopPropagation() { stopped = true; },
      stopImmediatePropagation() { stopped = true; }
    };
    for (const capture of [true, false]) {
      if (capture === false && targetAfterCapture !== null) targetAttr = targetAfterCapture;
      for (const listener of listeners.get(type) || []) {
        if (listener.capture === capture && !stopped) listener.callback(event);
      }
    }
    return { prevented, stopped };
  }

  assert.deepEqual(followLink({ download: true }), { prevented: false, stopped: false });
  assert.deepEqual(followLink({ download: true, ctrlKey: true }), { prevented: false, stopped: false });
  assert.deepEqual(followLink({ target: '', targetAfterCapture: '_blank' }), { prevented: true, stopped: true });
  assert.deepEqual(followLink({ target: '', type: 'auxclick', button: 1 }), { prevented: true, stopped: true });
  assert.deepEqual(followLink({ target: '', ctrlKey: true }), { prevented: true, stopped: true });
  assert.deepEqual(followLink({ target: '_blank' }), { prevented: true, stopped: true });
  assert.deepEqual(opened, [
    'https://files.test/report.pdf',
    'https://files.test/report.pdf',
    'https://files.test/report.pdf',
    'https://files.test/report.pdf'
  ]);
  assert.equal(h.requests.length, 0);
});

test('live iframe installs popup guards on its load event', () => {
  const h = harness();
  const { tab, pane } = h.addTab('popup-test');
  pane.innerHTML = '<iframe class="proxy-frame" id="frame-popup-test"></iframe>';
  const frame = pane.querySelector('.proxy-frame');
  vm.runInContext(applicationFunction('installFramePopupGuards'), h.context);
  h.context.watchTabFrame(tab, pane, frame);
  frame.dispatch('load');
  assert.equal(frame.contentWindow.__auroraOpenWrapped, true);
  assert.equal(frame.contentDocument.listeners.get('click').length, 2);
  assert.equal(frame.contentDocument.listeners.get('auxclick').length, 2);
});

function installShortcuts(h) {
  let onKeydown;
  h.context.window.addEventListener = (name, callback) => { if (name === 'keydown') onKeydown = callback; };
  const start = source.indexOf('// 快捷键支持');
  const end = source.indexOf('// 系统主题变化时', start);
  assert.ok(start >= 0 && end > start);
  vm.runInContext(source.slice(start, end), h.context);
  return onKeydown;
}

test('dialogs take priority over shortcuts, close one layer at a time and cancel pending diagnostics', () => {
  const h = harness();
  const onKeydown = installShortcuts(h);
  const press = (key, details) => onKeydown({ key, preventDefault() {}, ...details });
  const opener = h.nodes.get('newTabBtn');
  let focused = false;
  opener.isConnected = true;
  opener.focus = () => { focused = true; };
  h.context.document.activeElement = opener;
  h.context.showDialog('settingsModal');
  press('t', { ctrlKey: true });
  assert.equal(h.state.tabs.length, 0);
  vm.runInContext('activeSelectTrigger = document.getElementById("newTabBtn")', h.context);
  press('Escape', { isComposing: true });
  assert.equal(focused, false);
  press('Escape');
  assert.equal(focused, true);
  assert.equal(h.state.ui.dialog.id, 'settingsModal');
  focused = false;
  press('Escape');
  assert.equal(h.state.ui.dialog, null);
  assert.equal(focused, true);
  h.context.showDialog('diagModal');
  const probe = new AbortController();
  h.state.diagnosticAbort = probe;
  h.context.closeDiagnosticsModal();
  assert.equal(probe.signal.aborted, true);
  h.context.showDialog('authLockModal');
  press('Escape');
  assert.equal(h.state.ui.dialog.id, 'authLockModal');
});

test('download shortcut Ctrl+J / Cmd+J toggles the Edge Downloads flyout', () => {
  const h = harness();
  let toggled = 0;
  h.context.toggleDownloadsFlyout = () => { toggled += 1; };
  const onKeydown = installShortcuts(h);
  for (const modifier of ['ctrlKey', 'metaKey']) {
    let prevented = false;
    onKeydown({ key: 'j', [modifier]: true, preventDefault() { prevented = true; } });
    assert.equal(prevented, true);
  }
  assert.equal(toggled, 2);
});

test('blocked sessionStorage retains URL token and strips the address before authentication', async () => {
  const denied = () => { throw new Error('Storage denied'); };
  const h = harness({ authenticated: false, href: 'https://aurora.test/?_aurora_token=secret&keep=1#top',
    storage: { getItem: denied, setItem: denied, removeItem: denied },
    fetch: async (url) => url === '/api/auth/status'
      ? response({ authRequired: true, authenticated: true }) : response({ ok: true }) });
  assert.equal(h.context.replacedUrl, '/?keep=1#top');
  assert.equal(h.requests.length, 0);
  assert.throws(() => h.context.authHeaders(), /请先完成访问验证/);
  assert.equal(await h.context.ensureAuthenticated(), true);
  assert.equal(h.requests[0].init.headers['X-Aurora-Token'], 'secret');
  assert.equal(h.requests[1].url, '/api/auth/session');
  h.state.startup.authenticated = true;
  assert.equal(h.context.authHeaders()['X-Aurora-Token'], 'secret');
  assert.equal(new URL(h.context.withToken('/lite-proxy/test')).searchParams.get('_aurora_token'), 'secret');
});

test('fetchJson rejects HTTP failures, malformed JSON and a stalled body with a deadline', async () => {
  const badHttp = harness({ fetch: async () => response({}, 503) });
  await assert.rejects(badHttp.context.fetchJson('/bad'), /HTTP 503/);
  const badJson = harness({ fetch: async () => ({ ok: true, json: async () => { throw new SyntaxError('bad JSON'); } }) });
  await assert.rejects(badJson.context.fetchJson('/bad'), /bad JSON/);
  const body = deferred();
  const stalled = harness({ fetch: async () => ({ ok: true, json: () => body.promise }) });
  const request = stalled.context.fetchJson('/stalled');
  await flush();
  stalled.fire(6000);
  await assert.rejects(request, /请求超时/);
  assert.equal(stalled.requests[0].init.signal.aborted, true);
  assert.equal(stalled.timers.size, 0);
});

test('authentication HTTP, network, schema and JSON failures never start business requests', async () => {
  const failures = [
    async () => response({}, 502),
    async () => { throw new Error('offline'); },
    async () => response({}),
    async () => ({ ok: true, json: async () => { throw new SyntaxError('bad JSON'); } })
  ];
  for (const fetch of failures) {
    const h = harness({ authenticated: false, fetch });
    await h.context.init();
    assert.deepEqual(h.requests.map((request) => request.url), ['/api/auth/status']);
    assert.equal(h.state.tabs.length, 0);
    assert.equal(h.state.startup.authenticated, false);
    assert.match(h.nodes.get('startupNotice').textContent, /无法验证访问权限/);
    assert.equal(h.nodes.get('startupRetryBtn').hidden, false);
    await h.context.loadBookmarks();
    await h.context.refreshHistoryCache();
    assert.equal(h.requests.length, 1);
  }
});

test('stalled authentication fails closed and remains retryable', async () => {
  let offline = true;
  const h = harness({ authenticated: false, fetch: async (url) => {
    if (offline) return new Promise(() => {});
    if (url === '/api/auth/status') return response({ authRequired: false, authenticated: true });
    return response(url === '/api/bookmarks' || url === '/api/history' ? [] : {});
  } });
  const first = h.context.init();
  await flush();
  h.fire(6000);
  await first;
  assert.equal(h.state.tabs.length, 0);
  assert.equal(h.requests.length, 1);
  offline = false;
  await h.context.init();
  assert.equal(h.state.tabs.length, 1);
  assert.equal(h.nodes.get('startupRetryBtn').hidden, true);
});

test('login waits for successful session exchange and wrong passwords allow another attempt', async () => {
  let correct = false;
  const h = harness({ authenticated: false, fetch: async (url) => {
    if (url === '/api/auth/status') return response({ authRequired: true, authenticated: false });
    if (url === '/api/auth/session') return response(correct ? { ok: true } : {}, correct ? 200 : 401);
    return response(url === '/api/bookmarks' || url === '/api/history' ? [] : {});
  } });
  const starting = h.context.init();
  await flush();
  assert.equal(h.nodes.get('authLockModal').classList.contains('open'), true);
  assert.equal(h.requests.length, 1);
  h.nodes.get('authLockInput').value = 'wrong';
  await h.nodes.get('authLockSubmitBtn').onclick();
  assert.equal(h.state.tabs.length, 0);
  assert.match(h.nodes.get('authLockErr').textContent, /密码错误/);
  assert.equal(h.nodes.get('authLockSubmitBtn').disabled, false);
  correct = true;
  h.nodes.get('authLockInput').value = 'correct';
  await h.nodes.get('authLockSubmitBtn').onclick();
  await starting;
  assert.equal(h.state.startup.authenticated, true);
  assert.equal(h.state.tabs.length, 1);
  assert.equal(h.nodes.get('authLockModal').classList.contains('open'), false);
  assert.equal(h.nodes.get('authLockInput').value, '');
});

test('home renders before independent startup data and failed data can be retried without duplicate tabs', async () => {
  const pending = Object.fromEntries(['/api/status', '/api/settings', '/api/bookmarks', '/api/history'].map((url) => [url, deferred()]));
  let retry = false;
  const h = harness({ authenticated: false, fetch: async (url) => {
    if (url === '/api/auth/status') return response({ authRequired: false, authenticated: true });
    if (!retry) return pending[url].promise;
    if (url === '/api/bookmarks') return response([{ title: 'Example', url: 'https://example.test/' }]);
    return response(url === '/api/history' ? [] : {});
  } });
  const starting = h.context.init();
  await flush();
  assert.equal(h.state.tabs.length, 1);
  assert.match(h.nodes.get(`pane-${h.state.tabs[0].id}`).innerHTML, /^newtab:/);
  assert.equal(h.requests.length, 5);
  pending['/api/settings'].resolve(response({ theme: 'dark', showBookmarksBar: false }));
  pending['/api/bookmarks'].resolve({ ok: true, json: async () => { throw new SyntaxError('broken bookmarks'); } });
  pending['/api/history'].resolve(response({}, 503));
  await flush();
  assert.equal(h.state.settings.theme, 'dark');
  h.fire(6000); // status never returned; it cannot hold the homepage hostage.
  await starting;
  assert.equal(h.state.tabs.length, 1);
  assert.equal(h.state.bookmarks.length, 0);
  assert.match(h.nodes.get('startupNotice').textContent, /书签加载失败/);
  assert.match(h.nodes.get('startupNotice').textContent, /历史记录加载失败/);
  retry = true;
  await h.context.init();
  assert.equal(h.state.tabs.length, 1);
  assert.equal(h.state.bookmarks[0].title, 'Example');
  assert.equal(h.nodes.get('startupRetryBtn').hidden, true);
});

test('an early search waits for engine status and settings but can start before bookmarks arrive', async () => {
  const status = deferred();
  const settings = deferred();
  const bookmarks = deferred();
  const h = harness({ authenticated: false, fetch: async (url) => {
    if (url === '/api/auth/status') return response({ authRequired: false, authenticated: true });
    if (url === '/api/status') return status.promise;
    if (url === '/api/settings') return settings.promise;
    if (url === '/api/bookmarks') return bookmarks.promise;
    return response([]);
  } });
  const startup = h.context.init();
  await flush();
  const tab = h.context.getActiveTab();
  const search = h.context.navigateTab(tab.id, 'aurora browser');
  status.resolve(response({ engine: 'lite' }));
  await flush();
  assert.equal(tab.loading, true);
  assert.equal(tab.url, 'fn://newtab');
  assert.equal(h.nodes.has(`frame-${tab.id}`), false);
  settings.resolve(response({ searchEngine: 'google' }));
  await search;
  assert.equal(tab.url, 'https://www.google.com/search?q=aurora%20browser');
  assert.equal(tab.kernel, 'lite');
  bookmarks.resolve(response([]));
  await startup;
});

test('script loading is bounded, cleans failed nodes and caches only successful loads', async () => {
  const h = harness({ autoLoadScripts: false });
  const first = h.context.loadScriptTag('/stalled.js');
  h.fire(4000);
  await assert.rejects(first, /脚本加载超时/);
  assert.equal(h.scripts[0].removed, true);
  const second = h.context.loadScriptTag('/stalled.js');
  assert.equal(h.scripts.length, 2);
  h.scripts[1].onload();
  await second;
  await h.context.loadScriptTag('/stalled.js');
  assert.equal(h.scripts.length, 2);
});

test('private targets remain blocked by the UI until the server explicitly enables them', async () => {
  const h = harness();
  const { tab, pane } = h.addTab('a');
  assert.equal(h.context.canUseScramjet('http://192.168.1.1/'), false);
  h.state.sj.ready = true;
  h.state.sj.controller = {};
  assert.equal(h.context.canUseScramjet('https://example.com/'), true);
  await h.context.navigateTab('a', 'http://192.168.1.1/');
  assert.equal(tab.kernel, 'blocked');
  assert.match(pane.innerHTML, /局域网访问已关闭/);
  assert.equal(h.requests.length, 0);
  h.state.privateNetworkProxy = true;
  assert.equal(h.context.canUseScramjet('http://192.168.1.1/'), true);
  assert.equal(h.context.canUseScramjet('https://192.168.1.1/'), false);
});

test('Scramjet has bounded activation and controller waits and a failed boot is retryable', async () => {
  for (const stall of ['ready', 'controller']) {
    const h = harness();
    const gate = deferred();
    installKernel(h, stall === 'ready'
      ? { serviceWorker: { ready: gate.promise } }
      : { wait: () => gate.promise });
    const first = h.context.bootScramjet();
    await flush();
    h.fire(4000);
    assert.equal(await first, false);
    assert.equal(h.state.sj.bootPromise, null);
    assert.equal(h.state.sj.ready, false);
    installKernel(h);
    assert.equal(await h.context.bootScramjet(), true);
    assert.equal(h.state.sj.ready, true);
    assert.equal(h.intervals.size, 1);
    assert.equal(await h.context.bootScramjet(), true);
    assert.equal(h.intervals.size, 1);
    gate.resolve({});
    await flush();
    assert.equal(h.state.sj.ready, true);
  }
});

test('total boot deadline invalidates late work before another attempt publishes its controller', async () => {
  const h = harness();
  const lateModule = deferred();
  installKernel(h);
  h.context.loadEpoxyModule = () => lateModule.promise;
  const first = h.context.bootScramjet();
  await flush();
  h.fire(12000);
  assert.equal(await first, false);
  assert.equal(h.state.sj.bootPromise, null);
  h.context.loadEpoxyModule = async () => ({ default: class EpoxyTransport {} });
  assert.equal(await h.context.bootScramjet(), true);
  const controller = h.state.sj.controller;
  lateModule.resolve({ default: class OldTransport {} });
  await flush();
  assert.equal(h.state.sj.controller, controller);
  assert.equal(h.intervals.size, 1);
});

test('rapid lite navigation ignores an old asynchronous proxy URL and records only the live navigation', async () => {
  const h = harness();
  const { tab, pane } = h.addTab('a');
  const firstUrl = deferred();
  h.context.buildProxySrc = (url) => url.includes('first') ? firstUrl.promise : Promise.resolve('/lite-proxy/second');
  const first = h.context.navigateTab('a', 'https://first.test/');
  const second = h.context.navigateTab('a', 'https://second.test/');
  await second;
  const frame = h.nodes.get('frame-a');
  firstUrl.resolve('/lite-proxy/first');
  await first;
  assert.equal(h.nodes.get('frame-a'), frame);
  assert.equal(pane.querySelector('.proxy-frame').src, '/lite-proxy/second');
  assert.equal(tab.url, 'https://second.test/');
  assert.deepEqual(tab.history, ['https://a.test/', 'https://second.test/']);
  assert.deepEqual(h.requests.map((request) => JSON.parse(request.init.body).url), ['https://second.test/']);
  assert.equal(frame.getAttribute('sandbox'), 'allow-scripts allow-forms allow-downloads');
  assert.equal(frame.getAttribute('referrerpolicy'), 'no-referrer');
});

test('late kernel startup cannot replace a newer home navigation', async () => {
  const h = harness();
  const { tab, pane } = h.addTab('a');
  const boot = deferred();
  h.state.engineMode = 'scramjet';
  h.context.bootScramjet = () => boot.promise;
  const first = h.context.navigateTab('a', 'https://pending-kernel.test/');
  await h.context.navigateTab('a', 'fn://newtab');
  boot.resolve(false);
  await first;
  assert.equal(tab.url, 'fn://newtab');
  assert.deepEqual(tab.history, ['https://a.test/', 'fn://newtab']);
  assert.equal(pane.innerHTML, 'newtab:a');
  assert.equal(h.nodes.get('frame-a'), undefined);
  assert.equal(h.requests.length, 0);
});

test('closing a tab invalidates pending work and its load callbacks without changing the active tab', async () => {
  const h = harness();
  const { tab, pane } = h.addTab('a');
  const { tab: active } = h.addTab('b');
  active.loading = true;
  const target = deferred();
  h.context.buildProxySrc = () => target.promise;
  const navigation = h.context.navigateTab('a', 'https://pending.test/');
  h.context.closeTab('a');
  const markupAtClose = pane.innerHTML;
  target.resolve('/lite-proxy/late');
  await navigation;
  assert.equal(h.state.tabs.includes(tab), false);
  assert.equal(pane.innerHTML, markupAtClose);
  assert.equal(h.nodes.get('frame-a'), undefined);
  assert.equal(active.loading, true);
  assert.equal(h.requests.length, 0);
});

test('returning from Scramjet to newtab destroys the old frame and later navigation creates a live frame', async () => {
  const h = harness();
  const { tab, pane } = h.addTab('a');
  let destroys = 0;
  let creates = 0;
  const watchers = [];
  h.context.$scramjetUtils = { UrlWatcherPlugin: class UrlWatcherPlugin { constructor(callback) { watchers.push(callback); } } };
  h.state.sj.ready = true;
  h.state.sj.controller = { createFrame() { creates++; return { go() {}, destroy() { destroys++; } }; } };
  h.context.canUseScramjet = () => true;
  await h.context.navigateTab('a', 'https://first.test/');
  const oldFrame = h.nodes.get('frame-a');
  const oldLoad = oldFrame.callbacks('load')[0];
  await h.context.navigateTab('a', 'fn://newtab');
  assert.equal(tab.sjFrame, null);
  assert.equal(destroys, 1);
  assert.equal(oldFrame.src, 'about:blank');
  assert.equal(oldFrame.removed, true);
  assert.equal(tab.loadTimer, null);
  oldLoad();
  watchers[0]('https://stale.test/');
  assert.equal(tab.url, 'fn://newtab');
  assert.equal(tab.title, '新标签页');
  assert.equal(pane.innerHTML, 'newtab:a');
  await h.context.navigateTab('a', 'https://next.test/');
  assert.equal(creates, 2);
  assert.notEqual(h.nodes.get('frame-a'), oldFrame);
});

test('explicit Scramjet A to B navigation rejects late A watcher and loading callbacks and releases its frame', async () => {
  const h = harness();
  const { tab } = h.addTab('a', 'fn://newtab');
  const watchers = [];
  const controllers = [];
  h.context.$scramjetUtils = { UrlWatcherPlugin: class UrlWatcherPlugin { constructor(callback) { watchers.push(callback); } } };
  h.state.sj.ready = true;
  h.state.sj.controller = { createFrame() {
    const frame = { go() {}, destroyed: false, destroy() { frame.destroyed = true; } };
    controllers.push(frame);
    return frame;
  } };
  await h.context.navigateTab('a', 'https://a.test/');
  const frameA = h.nodes.get('frame-a');
  const oldLoad = frameA.callbacks('load')[0];
  const oldError = frameA.callbacks('error')[0];
  const oldTimerId = tab.loadTimer;
  const oldTimeout = h.timers.get(oldTimerId).callback;
  await h.context.navigateTab('a', 'https://b.test/');
  const frameB = h.nodes.get('frame-a');
  const timerB = tab.loadTimer;
  const expected = { url: tab.url, title: tab.title, history: Array.from(tab.history),
    historyIndex: tab.historyIndex, awaitingLocation: tab.awaitingLocation, requests: h.requests.length };

  watchers[0]('https://a.test/');
  assert.deepEqual({ url: tab.url, title: tab.title, history: Array.from(tab.history),
    historyIndex: tab.historyIndex, awaitingLocation: tab.awaitingLocation, requests: h.requests.length }, expected);
  oldLoad();
  oldError();
  oldTimeout();
  assert.equal(tab.loading, true);
  assert.equal(tab.loadError, '');
  assert.equal(tab.loadTimer, timerB);
  assert.equal(h.timers.has(timerB), true);
  assert.equal(h.timers.has(oldTimerId), false);
  assert.notEqual(frameB, frameA);
  assert.equal(controllers.length, 2);
  assert.equal(controllers[0].destroyed, true);
  assert.equal(frameA.removed, true);
  assert.equal(frameA.src, 'about:blank');
  assert.equal(frameA.callbacks('load').length, 0);
  assert.equal(frameA.callbacks('error').length, 0);
  assert.equal(frameB.callbacks('load').length, 1);
  assert.equal(frameB.callbacks('error').length, 1);
});

test('Scramjet records page clicks once and replaces the initial target on a landing redirect', async () => {
  const h = harness();
  const { tab } = h.addTab('a', 'fn://newtab');
  const watchers = [];
  h.context.$scramjetUtils = { UrlWatcherPlugin: class UrlWatcherPlugin { constructor(callback) { watchers.push(callback); } } };
  h.state.sj.ready = true;
  h.state.sj.controller = { createFrame() { return { go() {}, destroy() {} }; } };
  await h.context.navigateTab('a', 'https://a.test/');
  await h.context.navigateTab('a', 'b.test');
  const watcher = watchers[watchers.length - 1];
  const frameB = h.nodes.get('frame-a');
  const historyWrites = h.requests.length;
  assert.equal(tab.awaitingLocation, true);
  watcher('https://b.test/');
  assert.equal(tab.awaitingLocation, false);
  assert.equal(tab.history.length, 3);
  assert.equal(h.requests.length, historyWrites);
  watcher('https://b.test/clicked');
  watcher('https://redirected.test/final');
  assert.equal(tab.url, 'https://redirected.test/final');
  assert.equal(tab.title, 'redirected.test');
  assert.deepEqual(Array.from(tab.history), ['fn://newtab', 'https://a.test/', 'https://b.test/',
    'https://b.test/clicked', 'https://redirected.test/final']);
  assert.equal(tab.historyIndex, 4);
  assert.equal(h.requests.length, historyWrites + 2);
  assert.equal(h.nodes.get('frame-a'), frameB);
  frameB.dispatch('load');
  assert.equal(tab.loading, false);
  assert.equal(tab.loadTimer, null);

  // A redirect may be the first watcher event after an explicit go().
  await h.context.navigateTab('a', 'https://next.test/start');
  watchers[watchers.length - 1]('https://next.test/redirected');
  assert.equal(tab.url, 'https://next.test/redirected');
  assert.equal(tab.awaitingLocation, false);
  assert.deepEqual(tab.history.slice(-2), ['https://redirected.test/final', 'https://next.test/redirected']);
  await h.context.moveInHistory(-1);
  assert.equal(tab.url, 'https://redirected.test/final');
  await h.context.moveInHistory(1);
  assert.equal(tab.url, 'https://next.test/redirected');
  assert.equal(tab.history.length, 6);
});

test('a landing redirect back to the previous page needs just one Back and keeps the forward path', async () => {
  const h = harness();
  const { tab } = h.addTab('a', 'fn://newtab');
  await h.context.navigateTab('a', 'example.test');
  await h.context.navigateTab('a', 'example.test/login');
  await h.context.navigateTab('a', 'other.test');
  await h.context.moveInHistory(-1);
  h.context.syncFrameLocation(tab, 'https://example.test/');
  assert.deepEqual(tab.history, ['fn://newtab', 'https://example.test/', 'https://other.test/']);
  assert.equal(tab.historyIndex, 1);
  await h.context.moveInHistory(-1);
  assert.equal(tab.url, 'fn://newtab');
});

test('stopping before a new frame is ready keeps the page live and never edits its bookmark', async () => {
  const h = harness();
  const { tab } = h.addTab('a', 'fn://newtab');
  installFrameRegistry(h);
  h.state.bookmarks = [{ title: 'Page', url: 'https://a.test/' }];
  await h.context.navigateTab('a', 'a.test');
  const frame = h.nodes.get('frame-a');
  frame.dispatch('load');
  const gate = deferred();
  h.state.startup.navigationReady = gate.promise;
  const pending = h.context.navigateTab('a', 'b.test');
  assert.equal(h.nodes.get('urlInput').value, 'https://b.test/');
  assert.equal(h.nodes.get('starBtn').disabled, true);
  h.context.stopTabLoading(tab);
  gate.resolve();
  await pending;
  assert.equal(h.nodes.get('frame-a'), frame);
  assert.equal(h.nodes.get('urlInput').value, 'https://a.test/');
  assert.equal(h.nodes.get('starBtn').disabled, false);
  assert.equal(h.nodes.get('starBtn').classList.contains('starred'), true);
  tab.sjFrame.plugins.at(-1).onUrlChange('https://a.test/click');
  assert.deepEqual(tab.history, ['fn://newtab', 'https://a.test/', 'https://a.test/click']);
});

test('stop and retry use the current page without extending history or accepting stale load events', async () => {
  const h = harness();
  const { tab, pane } = h.addTab('a', 'fn://newtab');
  const start = source.indexOf("document.getElementById('reloadBtn').onclick");
  const end = source.indexOf("document.getElementById('homeBtn').onclick", start);
  vm.runInContext(source.slice(start, end), h.context);
  await h.context.navigateTab('a', 'example.test');
  const reload = h.nodes.get('reloadBtn');
  const retry = h.nodes.get('pageRetryBtn');
  const late = h.nodes.get('frame-a').callbacks('load')[0];
  assert.equal(reload.title, '停止加载');
  reload.onclick();
  assert.match(pane.innerHTML, /已停止加载/);
  assert.equal(tab.loading, false);
  assert.equal(retry.hidden, false);
  retry.onclick();
  await flush();
  late();
  assert.equal(tab.loading, true);
  assert.equal(retry.hidden, true);
  h.nodes.get('frame-a').dispatch('load');
  assert.equal(tab.loading, false);
  assert.equal(tab.loadError, '');
  assert.deepEqual(tab.history, ['fn://newtab', 'https://example.test/']);
});

test('Scramjet 0.1.0 frames registry stays bounded without destroy across navigation, home, lite and close', async () => {
  const h = harness();
  const { tab: a, pane: paneA } = h.addTab('a', 'fn://newtab');
  const { tab: b } = h.addTab('b', 'fn://newtab');
  const controller = installFrameRegistry(h);
  const registry = controller.frames;
  await h.context.navigateTab('b', 'https://background.test/');
  const frameB = b.sjFrame;
  for (let i = 0; i < 12; i++) {
    const previous = a.sjFrame;
    await h.context.navigateTab('a', `https://a.test/page-${i}`);
    assert.equal(typeof a.sjFrame.destroy, 'undefined');
    assert.equal(controller.frames, registry);
    assert.equal(registry.length, 2);
    assert.equal(registry[0], frameB);
    assert.equal(registry[1], a.sjFrame);
    if (previous) {
      assert.equal(previous.element.removed, true);
      assert.equal(previous.element.src, 'about:blank');
      assert.equal(previous.element.callbacks('load').length, 0);
      assert.equal(previous.element.callbacks('error').length, 0);
    }
  }
  await h.context.navigateTab('a', 'fn://newtab');
  assert.deepEqual(registry, [frameB]);
  h.context.disposeTabFrame(a, paneA);
  assert.deepEqual(registry, [frameB]);
  await h.context.navigateTab('a', 'https://a.test/again');
  assert.equal(registry.length, 2);
  h.state.privateNetworkProxy = true;
  await h.context.navigateTab('a', 'https://192.168.1.1/');
  assert.equal(a.kernel, 'lite');
  assert.deepEqual(registry, [frameB]);
  h.context.closeTab('b');
  assert.deepEqual(registry, []);
  await h.context.navigateTab('a', 'https://a.test/final');
  assert.equal(registry.length, 1);
  h.context.closeTab('a');
  assert.deepEqual(registry, []);
  assert.equal(h.timers.size, 0);
});

test('frame release uses its owning controller and preserves native destroy and failure cleanup', async () => {
  for (const mode of ['absent', 'native', 'throw']) {
    const h = harness();
    const { tab, pane } = h.addTab('a', 'fn://newtab');
    const owner = installFrameRegistry(h);
    await h.context.navigateTab('a', 'https://a.test/');
    const frame = tab.sjFrame;
    const element = frame.element;
    let destroys = 0;
    if (mode !== 'absent') frame.destroy = () => {
      destroys++;
      if (mode === 'throw') throw new Error('native destroy failed');
      owner.frames.splice(owner.frames.indexOf(frame), 1);
      frame.controller = null;
    };
    const unrelatedFrame = {};
    const replacement = { frames: [unrelatedFrame] };
    h.state.sj.controller = replacement;
    h.context.disposeTabFrame(tab, pane);
    h.context.disposeTabFrame(tab, pane);
    assert.deepEqual(owner.frames, []);
    assert.deepEqual(replacement.frames, [unrelatedFrame]);
    assert.equal(destroys, mode === 'absent' ? 0 : 1);
    assert.equal(tab.sjFrame, null);
    assert.equal(tab.awaitingLocation, false);
    assert.equal(tab.loadTimer, null);
    assert.equal(element.removed, true);
    assert.equal(element.callbacks('load').length, 0);
    assert.equal(element.callbacks('error').length, 0);
  }
});

test('background load events and timeouts update only their owning navigation and switching tabs restores loading UI', async () => {
  const h = harness();
  h.context.canUseScramjet = () => false;
  const { tab: a } = h.addTab('a');
  const { tab: b } = h.addTab('b');
  await h.context.navigateTab('a', 'https://a.test/');
  await h.context.navigateTab('b', 'https://b.test/');
  const staleLoadB = h.nodes.get('frame-b').callbacks('load')[0];
  const timeoutA = h.timers.get(a.loadTimer).callback;
  h.nodes.get('frame-a').contentDocument.title = 'Background A';
  h.nodes.get('frame-a').dispatch('load');
  assert.equal(a.loading, false);
  assert.equal(a.title, 'Background A');
  assert.equal(b.loading, true);
  assert.equal(h.nodes.get('loadingBar').classList.contains('active'), true);
  h.fire(15000);
  assert.equal(b.loading, false);
  assert.match(b.loadError, /加载超时/);
  await h.context.navigateTab('b', 'https://b-new.test/');
  staleLoadB();
  assert.equal(b.loading, true);
  await h.context.navigateTab('a', 'fn://newtab');
  timeoutA();
  assert.equal(a.loading, false);
  assert.equal(a.loadError, '');
  h.context.switchTab('a');
  assert.equal(h.nodes.get('loadingBar').classList.contains('active'), false);
  h.context.switchTab('b');
  assert.equal(h.nodes.get('loadingBar').classList.contains('active'), true);
});

test('Scramjet frame failure preserves the lite fallback', async () => {
  const h = harness();
  h.addTab('a');
  h.state.sj.ready = true;
  h.state.sj.controller = { createFrame() { throw new Error('frame unavailable'); } };
  h.context.canUseScramjet = () => true;
  await h.context.navigateTab('a', 'https://fallback.test/');
  assert.equal(h.state.tabs[0].kernel, 'lite');
  assert.ok(h.nodes.get('frame-a').src.startsWith('/lite-proxy/'));
});

test('Lite records one history entry per page even when the bridge repeats a URL with a new title', async () => {
  const h = harness();
  const { tab } = h.addTab('a', 'fn://newtab');
  await h.context.navigateTab('a', 'example.test');
  const frame = h.nodes.get('frame-a');
  const report = (url, title) => h.context.onFrameNavigationMessage({
    source: frame.contentWindow, origin: 'null', data: { type: 'fn-browser-nav', tabId: 'a', url, title }
  });
  report('https://example.test/', 'Example');
  report('https://example.test/path', 'example.test');
  report('https://example.test/path', 'Page title');
  assert.equal(tab.title, 'Page title');
  assert.deepEqual(tab.history, ['fn://newtab', 'https://example.test/', 'https://example.test/path']);
  assert.deepEqual(h.requests.map(request => JSON.parse(request.init.body).url),
    ['https://example.test/', 'https://example.test/path']);
  await h.context.moveInHistory(-1);
  assert.equal(tab.url, 'https://example.test/');
  await h.context.moveInHistory(-1);
  assert.equal(tab.url, 'fn://newtab');
  assert.equal(h.nodes.get('backBtn').disabled, true);
  await h.context.moveInHistory(1);
  await h.context.navigateTab('a', 'other.test');
  assert.deepEqual(tab.history, ['fn://newtab', 'https://example.test/', 'https://other.test/']);
  assert.equal(h.nodes.get('forwardBtn').disabled, true);
});

test('navigation messages reject forged sources, origins and mismatched tab ids and accept the real opaque frame', async () => {
  const h = harness();
  h.context.canUseScramjet = () => false;
  const { tab: a } = h.addTab('a');
  const { tab: b } = h.addTab('b');
  await h.context.navigateTab('a', 'https://a.test/');
  await h.context.navigateTab('b', 'https://b.test/');
  const frameA = h.nodes.get('frame-a');
  const send = (origin, eventSource, tabId) => h.context.onFrameNavigationMessage({ origin, source: eventSource,
    data: { type: 'fn-browser-nav', title: 'New title', url: 'https://updated.test/', tabId } });
  const snapshot = JSON.stringify([a, b], (key, value) => key === 'frameCleanup' ? undefined : value);
  send('null', {}, 'a');
  send('https://evil.test', frameA.contentWindow, 'a');
  send('null', frameA.contentWindow, 'b');
  send('null', frameA.contentWindow, 'closed-tab');
  assert.equal(JSON.stringify([a, b], (key, value) => key === 'frameCleanup' ? undefined : value), snapshot);
  send('null', frameA.contentWindow, 'a');
  assert.equal(a.url, 'https://updated.test/');
  assert.equal(a.title, 'New title');
  assert.equal(b.url, 'https://b.test/');
  h.context.closeTab('a');
  send('null', frameA.contentWindow, 'a');
  assert.equal(b.url, 'https://b.test/');
});

test('Safari Compact shell preserves viewport, design tokens and mobile 16px anti-zoom rules', () => {
  assert.match(html, /viewport-fit=cover/);
  assert.match(html, /height:\s*100dvh/);
  assert.match(html, /\.safari-chrome\b/);
  assert.match(html, /\.mobile-dock-bg\b/);
  assert.match(html, /@media\s*\(max-width:\s*760px\)\s*and\s*\(hover:\s*none\)\s*and\s*\(pointer:\s*coarse\)/);
  assert.match(html, /\.hero-engine-btn\b/);
  assert.match(html, /\.hero-engine-menu\b/);
  assert.match(html, /id="settingsThemeSegmented"/);
  assert.match(html, /id="auroraSelectMenu"/);
  assert.match(html, /data-select-target="menuSearchEngine"/);
  for (const id of ['menuSearchEngine', 'settingsThemeSelect', 'tabSleepMinutesSelect', 'bmCatInput']) {
    assert.match(html, new RegExp(`id="${id}"`));
  }
  assert.match(html, /id="tlsSubtabs"/);
  assert.match(html, /id="acmeProviderSegmented"/);
  assert.match(html, /id="saveCustomCertBtn"/);
  assert.match(html, /id="acmeIssueBtn"/);
  assert.match(html, /id="fnosRefreshCertBtn"/);
  assert.equal(/id="heroEngine-/.test(html), false, 'Expected custom Start Page search engine switcher instead of raw select');
  assert.equal(/transition:[^;]*flex-basis/.test(html), false, 'Avoid layout-thrashing flex-basis transition');
  assert.match(html, /\.url-input[\s\S]*font-size:\s*16px/);
  assert.equal(/var\(--(?:border|text)\)/.test(html), false, 'Found undefined CSS variable var(--border) or var(--text)');
});

function omniboxHarness(options = {}) {
  const h = harness(options);
  const { document } = h.context;
  const input = h.nodes.get('urlInput');
  input.focus = () => {
    if (document.activeElement === input) return;
    document.activeElement = input;
    input.dispatch('focus');
  };
  input.blur = () => {
    document.activeElement = null;
    input.dispatch('blur');
  };
  input.setSelectionRange = (start, end) => { input.selectionStart = start; input.selectionEnd = end; };
  function type(text, inputType = 'insertText') {
    input.value = text;
    input.setSelectionRange(text.length, text.length);
    input.dispatch('input', { inputType });
  }
  for (const id of ['omnibox', 'omniDropdown', 'urlClearBtn']) document.createElement('div').id = id;
  const dd = h.nodes.get('omniDropdown');
  dd.querySelectorAll = (selector) => {
    if (selector !== '.omni-row') return [];
    if (!dd.children.length) {
      for (const [, id] of dd.innerHTML.matchAll(/class="omni-row" id="([^"]+)"/g)) {
        const row = dd.appendChild(document.createElement('div'));
        row.id = id;
        row.scrollIntoView = ({ block }) => { row.scrolled = block; };
      }
    }
    return dd.children;
  };
  const omniStart = source.indexOf('const omni = ');
  const inputStart = source.indexOf('const urlInputEl = ');
  vm.runInContext(source.slice(omniStart, source.indexOf('// 页内查找', omniStart)), h.context);
  vm.runInContext(source.slice(inputStart, source.indexOf('function toggleTheme(', inputStart)), h.context);
  return { ...h, input, type, dd, omni: vm.runInContext('omni', h.context) };
}

test('omnibox deduplicates navigation targets and distinguishes explicit search from opening a URL', async () => {
  const h = omniboxHarness();
  const { tab } = h.addTab('a');
  h.state.settings.searchEngine = 'baidu';
  h.state.historyCache = [{ title: 'History', url: 'https://example.test/' }, { title: 'Doc', url: 'https://example.test/doc' }];
  h.state.bookmarks = [{ title: 'Document', url: 'https://example.test/doc' }];
  h.input.focus();
  h.type('example.test');
  assert.deepEqual(Array.from(h.omni.items, (it) => it.kind), ['打开', '历史', '搜索']);
  assert.equal(h.omni.items[0].target, 'https://example.test');
  h.input.dispatch('keydown', { key: 'ArrowUp' });
  assert.equal(h.input.value, 'example.test');
  h.input.dispatch('keydown', { key: 'Enter' });
  await flush();
  assert.equal(tab.url, 'https://www.baidu.com/s?wd=example.test');
  assert.equal(h.input.value, tab.url);
  h.input.focus();
  h.type('https://example.test/search?q=foo');
  h.dd.children[0].dispatch('click');
  await flush();
  assert.equal(tab.url, 'https://example.test/search?q=foo');
});

test('omnibox preserves the original completion URL and discards it on further edits or Escape', async () => {
  const h = omniboxHarness();
  const { tab } = h.addTab('a');
  const url = 'http://www.example.test/docs/';
  h.state.bookmarks = [{ title: 'Docs', url }];
  h.input.focus();
  h.type('exa');
  assert.equal(h.input.value, 'example.test/docs');
  assert.equal(h.input.selectionStart, 3);
  assert.match(h.omni.items.at(-1).title, /“exa”/);
  h.input.dispatch('keydown', { key: 'Enter' });
  await flush();
  assert.equal(tab.url, url);
  h.input.focus();
  h.type('exa');
  h.type('other.test');
  h.input.dispatch('keydown', { key: 'Enter' });
  await flush();
  assert.equal(tab.url, 'https://other.test/');
  h.input.focus();
  h.type('discard this edit');
  h.input.dispatch('keydown', { key: 'Escape' });
  assert.equal(h.input.value, tab.url);
  assert.equal(h.omni.open, false);
  h.input.focus();
  h.type('https://example.test', 'insertFromPaste');
  assert.equal(h.input.value, 'https://example.test');
  h.type('example.test', 'insertFromPaste');
  assert.equal(h.input.value, 'example.test');
  h.nodes.get('urlClearBtn').onclick();
  h.fire(120);
  assert.equal(h.context.document.activeElement, h.input);
  assert.equal(h.input.value, '');
  assert.equal(h.omni.open, true);
  h.type('unfinished edit');
  h.input.blur();
  assert.equal(h.input.value, tab.url);
  assert.equal(h.omni.open, false);
});

test('omnibox completions respect case in paths, queries and fragments', () => {
  const h = omniboxHarness();
  h.state.bookmarks = [{ title: 'Docs', url: 'https://example.test/Doc?Key=Value#Part' }];
  h.input.focus();
  for (const raw of ['example.test/d', 'https://example.test/Doc?k', 'example.test/Doc?Key=Value#p']) {
    h.type(raw);
    assert.equal(h.input.value, raw);
  }
  h.type('HTTPS://EXAMPLE.TEST/D');
  assert.equal(h.input.value, 'HTTPS://EXAMPLE.TEST/Doc?Key=Value#Part');
});

test('omnibox keeps keyboard selection visible and stable during a late history refresh', async () => {
  const history = deferred();
  const h = omniboxHarness({ fetch: (url, init) => init.method ? response({}) : history.promise });
  const { tab } = h.addTab('a');
  h.state.historyCache = [{ title: 'One', url: 'https://one.test/' }, { title: 'Two', url: 'https://two.test/' }];
  h.input.focus();
  const renders = h.dd.markupWrites;
  h.input.dispatch('keydown', { key: 'ArrowUp' });
  const row = h.dd.children[1];
  assert.equal(row.scrolled, 'nearest');
  assert.equal(row.getAttribute('aria-selected'), 'true');
  assert.equal(h.input.getAttribute('aria-activedescendant'), row.id);
  history.resolve(response([]));
  await flush();
  assert.equal(h.dd.markupWrites, renders);
  h.input.dispatch('keydown', { key: 'Enter' });
  await flush();
  assert.equal(tab.url, 'https://two.test/');
  assert.equal(h.input.getAttribute('aria-expanded'), 'false');
});

test('omnibox history removal by click and Shift+Delete preserves edits and never navigates', async () => {
  const pending = deferred();
  const records = [{ title: 'One', url: 'https://one.test' }, { title: 'Two', url: 'https://two.test/' }];
  const h = omniboxHarness({ fetch: (url, init) => init.method === 'DELETE' ? pending.promise : response(records) });
  const { tab } = h.addTab('a');
  h.input.focus();
  await flush();
  assert.match(h.dd.innerHTML, /class="omni-delete"/);
  const target = h.context.document.createElement('button');
  target.className = 'omni-delete';
  h.dd.children[0].dispatch('click', { target });
  assert.equal(JSON.parse(h.requests.at(-1).init.body).url, records[0].url);
  h.type('two');
  pending.resolve(response({ ok: true }));
  await flush();
  assert.equal(h.input.value, 'two.test');
  assert.equal(h.omni.items[0].target, records[1].url);
  h.input.dispatch('keydown', { key: 'ArrowDown' });
  h.input.dispatch('keydown', { key: 'Delete', shiftKey: true });
  await flush();
  assert.equal(h.state.historyCache.length, 0);
  assert.equal(h.input.value, 'two');
  assert.equal(h.omni.selected, -1);
  assert.equal(h.context.document.activeElement, h.input);
  assert.equal(tab.navigationSeq, 0);
});

test('clearing history updates a newly focused omnibox and restores the typed prefix', async () => {
  const pending = deferred();
  const records = [{ title: 'Example', url: 'https://example.test/' }];
  const h = omniboxHarness({ fetch: (url, init) => init.method === 'DELETE' ? pending.promise : response(records) });
  h.addTab('a');
  h.context.document.createElement('button').id = 'sideClearHistory';
  h.context.window.confirm = () => true;
  const clearing = h.context.clearHistory();
  h.input.focus();
  await flush();
  h.type('exa');
  assert.equal(h.input.value, 'example.test');
  pending.resolve(response({ ok: true }));
  await clearing;
  assert.deepEqual(Array.from(h.omni.items, (item) => item.kind), ['搜索']);
  assert.equal(h.input.value, 'exa');
  assert.equal(h.omni.inline, null);
});

test('omnibox and start page defer Enter to the IME until composition completes', async () => {
  const h = omniboxHarness();
  const { tab, pane } = h.addTab('home', 'fn://newtab');
  for (const name of ['getHeroEngineMeta', 'formatHeroDate', 'renderNewTabPage']) vm.runInContext(applicationFunction(name), h.context);
  for (const id of ['heroInput-home', 'heroGo-home', 'heroEngineBtn-home', 'heroEngineMenu-home']) {
    h.context.document.createElement('div').id = id;
  }
  h.context.renderNewTabPage(pane, 'home');
  const hero = h.nodes.get('heroInput-home');
  hero.value = 'zhongwen';
  h.input.focus();
  h.input.dispatch('compositionstart');
  h.type('zhongwen');
  h.input.dispatch('keydown', { key: 'Enter' });
  h.input.dispatch('compositionend');
  for (const flags of [{ keyCode: 229 }, { isComposing: true }]) {
    hero.onkeydown({ key: 'Enter', ...flags });
    h.input.dispatch('keydown', { key: 'Enter', ...flags });
  }
  assert.equal(tab.navigationSeq, 0);
  h.type('中文');
  h.input.dispatch('keydown', { key: 'Enter' });
  await flush();
  assert.equal(new URL(tab.url).searchParams.get('q'), '中文');
  assert.equal(tab.navigationSeq, 1);
});

test('renderOmniDropdown opens upward from mobile bottom dock and downward on desktop', () => {
  const h = omniboxHarness();
  const { dd } = h;
  const omnibox = h.nodes.get('omnibox');
  let rect = { left: 16, top: 740, bottom: 780, width: 320 };
  omnibox.getBoundingClientRect = () => rect;
  h.context.window.innerWidth = 390;
  h.context.window.innerHeight = 844;
  vm.runInContext('omni.open = true; omni.items = [{ kind: "打开", title: "https://example.test", sub: "", target: "https://example.test" }]; renderOmniDropdown();', h.context);
  assert.equal(dd.style.top, 'auto');
  assert.equal(dd.style.bottom, '112px');
  assert.equal(dd.style.transformOrigin, 'bottom center');
  assert.equal(dd.classList.contains('open'), true);

  rect = { left: 80, top: 7, bottom: 39, width: 330 };
  h.context.window.innerWidth = 1280;
  h.context.window.innerHeight = 800;
  vm.runInContext('renderOmniDropdown();', h.context);
  assert.equal(dd.style.bottom, 'auto');
  assert.equal(dd.style.top, '45px');
  assert.equal(dd.style.transformOrigin, 'top left');
});

test('formatHeroDate formats solar date, weekday and Chinese lunar date', () => {
  const h = harness();
  vm.runInContext(applicationFunction('formatHeroDate'), h.context);
  assert.equal(h.context.formatHeroDate(new Date(2026, 11, 1)), '12月1日 星期二 十月廿三');
});

test('sw.js buffers POST request bodies to ArrayBuffer and strips embedder origin on top-level iframe navigations', async () => {
  const swSource = fs.readFileSync(path.resolve(__dirname, '../app/www/sw.js'), 'utf8');
  const listeners = new Map();
  const routed = [];
  const clientMap = new Map([
    ['shell-client', { url: 'https://192.168.1.196:18921/' }],
    ['proxied-client', { url: 'https://192.168.1.196:18921/~/sj/t1/f1/http%3A%2F%2F192.168.1.1%2Fcgi-bin%2Fluci' }]
  ]);
  const swSelf = {
    location: { origin: 'https://192.168.1.196:18921' },
    clients: {
      async get(id) { return clientMap.get(id); },
      claim: async () => {}
    },
    skipWaiting: () => {},
    addEventListener(type, fn) { listeners.set(type, fn); }
  };
  const swContext = vm.createContext({
    self: swSelf,
    URL,
    Headers,
    Response,
    Uint8Array,
    importScripts(...paths) {
      if (paths.includes('/proxy-request-body.js')) vm.runInContext(proxyBodySource, swContext);
    },
    $scramjetController: {
      shouldRoute: (e) => new URL(e.request.url).pathname.startsWith('/~/sj/'),
      route: async (e) => {
        routed.push(e);
        return { ok: true };
      }
    }
  });
  vm.runInContext(swSource, swContext);
  const onFetch = listeners.get('fetch');
  assert.equal(typeof onFetch, 'function');

  const dispatchFetch = async (event) => {
    let responsePromise;
    onFetch({
      ...event,
      respondWith(p) { responsePromise = p; }
    });
    assert.ok(responsePromise, 'Expected fetch event to be routed');
    return responsePromise;
  };

  // 1) POST form submission from inside proxied OpenWrt page: body buffered to ArrayBuffer, proxied clientId/referrer preserved.
  const payloadBytes = new TextEncoder().encode('luci_username=root&luci_password=secret');
  await dispatchFetch({
    clientId: 'proxied-client',
    resultingClientId: 'next-client',
    request: {
      url: 'https://192.168.1.196:18921/~/sj/t1/f1/http%3A%2F%2F192.168.1.1%2Fcgi-bin%2Fluci',
      referrer: 'https://192.168.1.196:18921/~/sj/t1/f1/http%3A%2F%2F192.168.1.1%2Fcgi-bin%2Fluci',
      destination: 'iframe',
      mode: 'navigate',
      method: 'POST',
      cache: 'default',
      headers: [['content-type', 'application/x-www-form-urlencoded']],
      body: new ReadableStream({
        start(controller) { controller.enqueue(payloadBytes); controller.close(); }
      })
    }
  });
  const postRouted = routed[0];
  assert.ok(postRouted.request.body instanceof ArrayBuffer);
  assert.equal(new TextDecoder().decode(postRouted.request.body), 'luci_username=root&luci_password=secret');
  assert.equal(postRouted.clientId, 'proxied-client');
  assert.equal(postRouted.request.referrer, 'https://192.168.1.196:18921/~/sj/t1/f1/http%3A%2F%2F192.168.1.1%2Fcgi-bin%2Fluci');

  // 2) Embedder-initiated iframe GET (address bar / bookmark / reload): strips shell clientId & referrer, keeps null body.
  await dispatchFetch({
    clientId: 'shell-client',
    resultingClientId: 'reloaded-client',
    request: {
      url: 'https://192.168.1.196:18921/~/sj/t1/f2/http%3A%2F%2F192.168.1.1%2Fcgi-bin%2Fluci',
      referrer: 'https://192.168.1.196:18921/',
      destination: 'iframe',
      mode: 'navigate',
      method: 'GET',
      cache: 'default',
      headers: [],
      body: null
    }
  });
  const reloadRouted = routed[1];
  assert.equal(reloadRouted.clientId, '');
  assert.equal(reloadRouted.resultingClientId, 'reloaded-client');
  assert.equal(reloadRouted.request.referrer, '');
  assert.equal(reloadRouted.request.body, null);

  let cancelled = false;
  const chunk = new Uint8Array(1024 * 1024);
  const oversized = new ReadableStream({
    start(controller) {
      for (let i = 0; i < 32; i++) controller.enqueue(chunk);
      controller.enqueue(Uint8Array.of(1));
    },
    cancel() { cancelled = true; }
  });
  const rejected = await dispatchFetch({ request: { ...postRouted.request, body: oversized } });
  assert.equal(rejected.status, 413);
  assert.equal(rejected.headers.get('cross-origin-embedder-policy'), 'credentialless');
  assert.equal(cancelled, true);
  assert.equal(oversized.locked, false);
  assert.equal(routed.length, 2);
});

test('bootScramjet checks for SW updates and installs the selector compatibility plugin', () => {
  assert.match(source, /registration\.update\(\)/);
  assert.match(source, /pendingSw\s*=\s*registration\s*&&\s*\(registration\.installing\s*\|\|\s*registration\.waiting\)/);
  assert.match(source, /createSelectorAttrCompatPlugin\(\)/);
});

test('Epoxy and the remembered fallback share bounded POST bodies and preserve the buffered bytes', async () => {
  const h = harness();
  installKernel(h);
  const calls = [];
  let transport;
  h.context.console.info = () => {};
  h.context.Blob = Blob;
  h.context.loadEpoxyModule = async () => ({ default: class EpoxyTransport {
    constructor() { transport = this; }
    request(url, method, body, headers) {
      calls.push({ body, headers });
      throw new Error('HTTP2 PROTOCOL_ERROR');
    }
  } });
  vm.runInContext(source.slice(source.indexOf('const SERVER_TRANSPORT_NULL_STATUSES'), source.indexOf('function normalizeTransportHeaders')), h.context);
  h.context.serverTransportFetch = (url, method, body) => body;
  assert.equal(await h.context.bootScramjet(), true);
  assert.ok(h.scripts.some(script => script.src === '/proxy-request-body.js'));
  vm.runInContext(proxyBodySource, h.context);
  const url = new URL('http://upload.test/');
  const upload = body => transport.request(url, 'POST', body, [['Connection', 'keep-alive']]);
  const tooLarge = new Uint8Array(32 * 1024 * 1024 + 1);
  await assert.rejects(upload(tooLarge), { code: 'REQUEST_BODY_TOO_LARGE' });
  assert.equal(calls.length, 0);

  const stream = new ReadableStream({
    start(controller) {
      controller.enqueue(Uint8Array.of(1, 2));
      controller.enqueue(Uint8Array.of(3));
      controller.close();
    }
  });
  const result = await upload(stream);
  assert.deepEqual(Array.from(new Uint8Array(result)), [1, 2, 3]);
  assert.equal(stream.locked, false);
  assert.equal(calls[0].body, result);
  assert.deepEqual(Array.from(calls[0].headers[0]), ['connection', 'close']);
  assert.equal(calls[0].headers.length, 1);

  const atLimit = tooLarge.subarray(1);
  assert.equal(await upload(atLimit), atLimit);
  await assert.rejects(upload(tooLarge.buffer), { code: 'REQUEST_BODY_TOO_LARGE' });
  assert.equal(calls.length, 1);
});

test('rewriteScramjetSelector rewrites URL attribute selectors to match scramjet-attr-* without breaking quotes or non-URL selectors', () => {
  const ctx = vm.createContext({});
  vm.runInContext(
    source.slice(
      source.indexOf('const SCRAMJET_SELECTOR_URL_ATTRS ='),
      source.indexOf('function createSelectorAttrCompatPlugin(')
    ),
    ctx
  );

  // OpenWrt LuCI 25.12 boot selector
  assert.equal(
    ctx.rewriteScramjetSelector('script[src*="/luci.js"]'),
    'script:is([scramjet-attr-src*="/luci.js"], :not([scramjet-attr-src])[src*="/luci.js"])'
  );
  // Multiple clauses & case-insensitivity flag
  assert.equal(
    ctx.rewriteScramjetSelector('a[href^="https://example.com" i], link[href$=".css"]'),
    'a:is([scramjet-attr-href^="https://example.com" i], :not([scramjet-attr-href])[href^="https://example.com" i]), link:is([scramjet-attr-href$=".css"], :not([scramjet-attr-href])[href$=".css"])'
  );
  // Presence-only [href] stays intact while value selector inside :not() is rewritten
  assert.equal(
    ctx.rewriteScramjetSelector('a[href]:not([href^="#"])'),
    'a[href]:not(:is([scramjet-attr-href^="#"], :not([scramjet-attr-href])[href^="#"]))'
  );
  // Quoted brackets inside non-URL attribute values are untouched
  assert.equal(
    ctx.rewriteScramjetSelector('div[title="foo[src=\'/luci.js\']"]'),
    'div[title="foo[src=\'/luci.js\']"]'
  );
  // Already targeting scramjet-attr-* stays idempotent
  assert.equal(
    ctx.rewriteScramjetSelector('script[scramjet-attr-src*="/luci.js"]'),
    'script[scramjet-attr-src*="/luci.js"]'
  );
  // Unquoted attribute value
  assert.equal(
    ctx.rewriteScramjetSelector('form[action*=luci]'),
    'form:is([scramjet-attr-action*=luci], :not([scramjet-attr-action])[action*=luci])'
  );

  // installScramjetSelectorCompat wraps querySelectorAll and falls back on SyntaxError
  const seen = [];
  const fakeWin = {
    Document: { prototype: {
      querySelector(sel) { seen.push(['dq', sel]); return sel; },
      querySelectorAll(sel) {
        seen.push(['dqa', sel]);
        if (sel.includes('BAD_CSS')) throw new SyntaxError('invalid');
        return [sel];
      }
    } },
    Element: { prototype: { querySelector(s) { return s; }, querySelectorAll(s) { return [s]; }, matches(s) { return Boolean(s); }, closest(s) { return s; } } },
    DocumentFragment: { prototype: { querySelector(s) { return s; }, querySelectorAll(s) { return [s]; } } }
  };
  ctx.installScramjetSelectorCompat(fakeWin);
  ctx.installScramjetSelectorCompat(fakeWin); // idempotent
  assert.deepEqual(
    fakeWin.Document.prototype.querySelectorAll('script[src*="/luci.js"]'),
    ['script:is([scramjet-attr-src*="/luci.js"], :not([scramjet-attr-src])[src*="/luci.js"])']
  );
  assert.equal(seen.length, 1);
  assert.throws(() => fakeWin.Document.prototype.querySelectorAll('script[src*="BAD_CSS"]'), SyntaxError);
  assert.equal(seen.length, 3); // tried rewritten, caught, retried original
});

test('shouldUseServerTransportFallback and serverTransportFetch recover from Epoxy HTTP/2 PROTOCOL_ERROR and decode streaming envelopes', async () => {
  const fetchCalls = [];
  const encodeEnvelope = (meta, bodyBytes) => {
    const metaBytes = new TextEncoder().encode(JSON.stringify(meta));
    const full = new Uint8Array(4 + metaBytes.length + bodyBytes.length);
    new DataView(full.buffer).setUint32(0, metaBytes.length, false);
    full.set(metaBytes, 4);
    full.set(bodyBytes, 4 + metaBytes.length);
    return full;
  };
  const makeChunkedStream = (bytes, splits) => new ReadableStream({
    start(controller) {
      let offset = 0;
      for (const size of splits) {
        controller.enqueue(bytes.subarray(offset, offset + size));
        offset += size;
      }
      if (offset < bytes.length) controller.enqueue(bytes.subarray(offset));
      controller.close();
    }
  });

  const ctx = vm.createContext({
    URL,
    Blob,
    TextEncoder,
    TextDecoder,
    ReadableStream,
    Uint8Array,
    ArrayBuffer,
    DataView,
    authHeaders: (extra = {}) => ({ ...extra, 'X-Aurora-Token': 'test-tok' }),
    fetch: async (url, init) => {
      fetchCalls.push({ url, init });
      const reqBuf = new Uint8Array(await init.body.arrayBuffer());
      const reqMetaLen = new DataView(reqBuf.buffer).getUint32(0, false);
      const reqMeta = JSON.parse(new TextDecoder().decode(reqBuf.subarray(4, 4 + reqMetaLen)));
      if (reqMeta.url.endsWith('/empty')) {
        const env = encodeEnvelope({ status: 204, statusText: 'No Content', headers: [['x-empty', '1']] }, new Uint8Array(0));
        return { ok: true, status: 200, body: makeChunkedStream(env, [2, 5]) };
      }
      const env = encodeEnvelope(
        {
          status: 200,
          statusText: 'OK',
          headers: [['content-type', 'text/html'], ['set-cookie', 'a=1'], ['set-cookie', 'b=2']]
        },
        new TextEncoder().encode('hello gemini stream')
      );
      // Split across length header, meta JSON, and body chunks to exercise incremental framing decoder
      return { ok: true, status: 200, body: makeChunkedStream(env, [2, 7, 15, 6]) };
    }
  });
  vm.runInContext(
    source.slice(
      source.indexOf('const SCRAMJET_SELECTOR_URL_ATTRS ='),
      source.indexOf('function rewriteScramjetSelector(')
    ),
    ctx
  );
  vm.runInContext(proxyBodySource, ctx);

  assert.equal(
    ctx.shouldUseServerTransportFallback(new Error('Hyper client: hyper_util::client::legacy::Error(SendRequest, hyper::Error(Http2, Error { kind: Reset(StreamId(3), PROTOCOL_ERROR, Library) })) (client error (http2 error))')),
    true
  );
  assert.equal(
    ctx.shouldUseServerTransportFallback(new Error('Hyper client: hyper_util::client::legacy::Error(SendRequest, hyper::Error(Parse(TooLarge))) (client error (message head is too large))')),
    true
  );
  assert.equal(ctx.shouldUseServerTransportFallback(new Error('HTTP ToStr: ToStrError')), true);
  assert.equal(ctx.shouldUseServerTransportFallback(new Error('ECONNREFUSED')), false);

  const res = await ctx.serverTransportFetch(new URL('https://gemini.google.com/app'), 'GET', null, [['accept', 'text/html']]);
  assert.equal(res.status, 200);
  assert.deepEqual(JSON.parse(JSON.stringify(res.headers)), [['content-type', 'text/html'], ['set-cookie', 'a=1'], ['set-cookie', 'b=2']]);
  const text = await new Response(res.body).text();
  assert.equal(text, 'hello gemini stream');
  assert.equal(fetchCalls[0].url, '/api/transport-fetch');
  assert.equal(fetchCalls[0].init.headers['X-Aurora-Token'], 'test-tok');

  const res204 = await ctx.serverTransportFetch(new URL('https://gemini.google.com/empty'), 'GET', null, []);
  assert.equal(res204.status, 204);
  assert.equal(res204.body, null);

  const uploadStream = new ReadableStream({
    start(controller) {
      controller.enqueue(Uint8Array.of(1, 2));
      controller.enqueue(Uint8Array.of(3));
      controller.close();
    }
  });
  await ctx.serverTransportFetch(new URL('https://gemini.google.com/upload'), 'POST', uploadStream, []);
  const requestBytes = new Uint8Array(await fetchCalls[2].init.body.arrayBuffer());
  const requestMetaLength = new DataView(requestBytes.buffer).getUint32(0, false);
  const requestBodyOffset = 4 + requestMetaLength;
  assert.deepEqual(Array.from(requestBytes.subarray(requestBodyOffset)), [1, 2, 3]);
  assert.equal(uploadStream.locked, false);
});

test('sw.js strips modern framing/isolation headers and guarantees COEP/CORP on proxied and 500 iframe responses', async () => {
  const swSource = fs.readFileSync(path.resolve(__dirname, '../app/www/sw.js'), 'utf8');
  const listeners = new Map();
  let nextMockResponse = null;
  const swSelf = {
    location: { origin: 'https://192.168.1.196:18921' },
    clients: { async get() { return null; }, claim: async () => {} },
    skipWaiting: () => {},
    addEventListener(type, fn) { listeners.set(type, fn); }
  };
  const swContext = vm.createContext({
    self: swSelf,
    URL,
    Headers,
    Response,
    importScripts: () => {},
    $scramjetController: {
      shouldRoute: (e) => new URL(e.request.url).pathname.startsWith('/~/sj/'),
      route: async () => nextMockResponse
    }
  });
  vm.runInContext(swSource, swContext);
  const onFetch = listeners.get('fetch');

  const dispatch = async (destination, mockResp) => {
    nextMockResponse = mockResp;
    let out;
    onFetch({
      clientId: '',
      resultingClientId: 'c1',
      request: {
        url: 'https://192.168.1.196:18921/~/sj/t1/f1/https%3A%2F%2Fgemini.google.com%2F',
        referrer: '',
        destination,
        mode: 'navigate',
        method: 'GET',
        cache: 'default',
        headers: new Headers(),
        body: null
      },
      respondWith(p) { out = p; }
    });
    return await out;
  };

  // 1) Strict Gemini-style 200 HTML response
  const okResp = await dispatch('iframe', new Response('<h1>ok</h1>', {
    status: 200,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'X-Frame-Options': 'DENY',
      'Content-Security-Policy': "frame-ancestors 'none'",
      'Document-Policy': 'force-load-at-top',
      'Document-Isolation-Policy': 'isolate-and-require-corp',
      'Integrity-Policy': 'blocked-destinations=(script)',
      'Origin-Agent-Cluster': '?1',
      'Supports-Loading-Mode': 'fenced-frame',
      'Cross-Origin-Opener-Policy': 'same-origin',
      'Cross-Origin-Embedder-Policy': 'require-corp',
      'Cross-Origin-Resource-Policy': 'same-site'
    }
  }));
  assert.equal(okResp.status, 200);
  assert.equal(okResp.headers.get('cross-origin-embedder-policy'), 'credentialless');
  assert.equal(okResp.headers.get('cross-origin-resource-policy'), 'same-origin');
  for (const blocked of [
    'x-frame-options', 'content-security-policy', 'document-policy',
    'document-isolation-policy', 'integrity-policy', 'origin-agent-cluster',
    'supports-loading-mode', 'cross-origin-opener-policy'
  ]) {
    assert.equal(okResp.headers.get(blocked), null, `Expected ${blocked} to be stripped`);
  }

  // 2) 500 Internal Service Worker Error without COEP gets COEP: credentialless so Chromium shows it instead of ERR_BLOCKED_BY_RESPONSE
  const errResp = await dispatch('iframe', new Response('Internal Service Worker Error', { status: 500 }));
  assert.equal(errResp.status, 500);
  assert.equal(errResp.headers.get('cross-origin-embedder-policy'), 'credentialless');
  assert.equal(errResp.headers.get('cross-origin-resource-policy'), 'same-origin');

  // 3) 204 No Content keeps null body without throwing
  const noContent = await dispatch('empty', new Response(null, { status: 204 }));
  assert.equal(noContent.status, 204);
  assert.equal(noContent.headers.get('cross-origin-resource-policy'), 'same-origin');
});

test('resolveSearch and getHeroEngineMeta support custom search engines with %s, {q}, and suffix append', () => {
  const h = harness();
  for (const name of ['getCustomSearchEngines', 'getAllSearchEngineKeys', 'resolveSearch', 'getHeroEngineMeta']) {
    vm.runInContext(applicationFunction(name), h.context);
  }
  h.state.settings.customSearchEngines = [
    { id: 'custom-searx', name: 'SearXNG', url: 'https://search.example.com/search?q=%s&lang=zh' },
    { id: 'custom-kagi', name: 'Kagi', url: 'https://kagi.com/search?q={q}' },
    { id: 'custom-prefix', name: 'Prefix', url: 'https://example.com/find?k=' }
  ];

  h.state.settings.searchEngine = 'custom-searx';
  assert.deepEqual({ ...h.context.resolveSearch('极光 浏览器') }, {
    name: 'SearXNG',
    url: 'https://search.example.com/search?q=%E6%9E%81%E5%85%89%20%E6%B5%8F%E8%A7%88%E5%99%A8&lang=zh'
  });
  assert.equal(h.context.getHeroEngineMeta('custom-searx').label, 'SearXNG');

  h.state.settings.searchEngine = 'custom-kagi';
  assert.equal(h.context.resolveSearch('nas').url, 'https://kagi.com/search?q=nas');

  h.state.settings.searchEngine = 'custom-prefix';
  assert.equal(h.context.resolveSearch('fnos').url, 'https://example.com/find?k=fnos');

  assert.deepEqual(
    Array.from(h.context.getAllSearchEngineKeys()),
    ['bing', 'baidu', 'google', 'duckduckgo', 'custom-searx', 'custom-kagi', 'custom-prefix']
  );
});

test('search bangs, bookmark HTML/JSON import-export, and User-Agent presets work reliably', () => {
  const h = harness();
  for (const name of ['resolveSearch', 'getEffectiveUserAgent', 'serializeBookmarksHtml', 'parseBookmarksImportText']) {
    vm.runInContext(applicationFunction(name), h.context);
  }
  h.state.settings.customSearchEngines = [
    { id: 'custom-sx', name: 'SearXNG', keyword: 'sx', url: 'https://sx.example.com/search?q=%s' }
  ];

  // Built-in bangs (with and without !) + custom engine keyword bang
  assert.deepEqual({ ...h.context.resolveSearch('gh aurora browser') }, {
    name: 'GitHub',
    url: 'https://github.com/search?q=aurora%20browser'
  });
  assert.deepEqual({ ...h.context.resolveSearch('!bili 飞牛') }, {
    name: 'Bilibili',
    url: 'https://search.bilibili.com/all?keyword=%E9%A3%9E%E7%89%9B'
  });
  assert.deepEqual({ ...h.context.resolveSearch('sx fnos') }, {
    name: 'SearXNG',
    url: 'https://sx.example.com/search?q=fnos'
  });

  // Bookmark HTML export -> parse round-trip + ignore javascript: links
  const exportedHtml = h.context.serializeBookmarksHtml([
    { title: 'GitHub', url: 'https://github.com/', category: '开发工具' },
    { title: 'Bilibili', url: 'https://www.bilibili.com/', category: '影音' }
  ]);
  assert.match(exportedHtml, /NETSCAPE-Bookmark-file-1/);
  const parsedHtml = h.context.parseBookmarksImportText(
    exportedHtml + '\n<DT><A HREF="javascript:alert(1)">Bad</A>'
  );
  assert.equal(parsedHtml.length, 2);
  assert.deepEqual({ ...parsedHtml[0] }, { title: 'GitHub', url: 'https://github.com/', category: '开发工具' });
  assert.deepEqual({ ...parsedHtml[1] }, { title: 'Bilibili', url: 'https://www.bilibili.com/', category: '影音' });

  // Bookmark JSON import
  const parsedJson = h.context.parseBookmarksImportText(JSON.stringify({
    bookmarks: [
      { title: 'FnOS', url: 'https://www.fnnas.com', category: 'NAS' },
      { title: 'Bad', url: 'file:///etc/passwd', category: 'Bad' }
    ]
  }));
  assert.equal(parsedJson.length, 1);
  assert.equal(parsedJson[0].url, 'https://www.fnnas.com');

  // Effective User-Agent
  h.state.settings.userAgentMode = 'auto';
  assert.equal(h.context.getEffectiveUserAgent(), '');
  h.state.settings.userAgentMode = 'mobile-iphone';
  assert.match(h.context.getEffectiveUserAgent(), /iPhone/);
  h.state.settings.userAgentMode = 'custom';
  h.state.settings.customUserAgent = 'MyCustomUA/2.0';
  assert.equal(h.context.getEffectiveUserAgent(), 'MyCustomUA/2.0');
});

test('popup guards intercept empty window.open + location.href, detached anchor.click, and normalizeSearchEngineUrlInput auto-converts pasted search URLs', () => {
  const h = harness();
  for (const name of ['installFramePopupGuards', 'normalizeSearchEngineUrlInput']) {
    vm.runInContext(applicationFunction(name), h.context);
  }
  const opened = [];
  h.context.openTabFromFramePopup = (url) => opened.push(url);

  // 1) Empty window.open('', '_blank') followed by popup.location.href = '...'
  const listeners = [];
  const AnchorCtor = function () {};
  AnchorCtor.prototype.click = function () { opened.push('NATIVE_CLICK'); };
  const fakeWin = {
    open() { throw new Error('native open must not be called'); },
    HTMLAnchorElement: AnchorCtor,
    document: { addEventListener(type, fn, cap) { listeners.push({ type, fn, cap }); } }
  };
  h.context.installFramePopupGuards(fakeWin);

  const popup = fakeWin.open('', '_blank');
  popup.location.href = 'https://www.bilibili.com/video/BV1hJ1vzjEs9/';
  assert.equal(opened.length, 1);
  assert.equal(opened[0], 'https://www.bilibili.com/video/BV1hJ1vzjEs9/');

  // 2) Detached anchor programmatic click (Bilibili video card pattern)
  const detachedAnchor = Object.create(AnchorCtor.prototype);
  detachedAnchor.hasAttribute = () => false;
  detachedAnchor.getAttribute = (k) => (k === 'target' ? '_blank' : k === 'scramjet-attr-href' ? 'https://www.bilibili.com/video/BV2test/' : '');
  detachedAnchor.click();
  assert.equal(opened.length, 2);
  assert.equal(opened[1], 'https://www.bilibili.com/video/BV2test/');

  // 3) Smart search URL normalization (no manual %s needed)
  assert.equal(
    h.context.normalizeSearchEngineUrlInput('https://www.zhihu.com/search?type=content&q=aurora'),
    'https://www.zhihu.com/search?type=content&q=%s'
  );
  assert.equal(
    h.context.normalizeSearchEngineUrlInput('https://search.bilibili.com/all?keyword=fnos'),
    'https://search.bilibili.com/all?keyword=%s'
  );
  assert.equal(
    h.context.normalizeSearchEngineUrlInput('https://kagi.com/search?q=%s'),
    'https://kagi.com/search?q=%s'
  );
});
