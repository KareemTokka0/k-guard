/* K Guard runtime translator (new file). Load after app.js, guards.js, vault.js, tools.js
 * and after i18n-en.js:  <script src="i18n-en.js"></script><script src="i18n.js"></script>
 * Arabic stays the default. When localStorage 'kg-lang' is 'en' the page is switched to English:
 * html lang/dir change, every text node and placeholder/title/aria-label/alt is translated, and a
 * MutationObserver translates newly rendered content. Nothing is translated in Arabic mode. */
(function () {
  'use strict';

  var KEY = 'kg-lang';
  var lang = 'ar';
  try { lang = localStorage.getItem(KEY) === 'en' ? 'en' : 'ar'; } catch (e) { lang = 'ar'; }
  window.kgLang = lang;

  window.kgSetLang = function (l) {
    try { localStorage.setItem(KEY, l === 'en' ? 'en' : 'ar'); } catch (e) { /* storage blocked */ }
    location.reload();
  };

  if (lang !== 'en') {
    window.kgT = function (s) { return s; };
    return;
  }

  var AR = /[؀-ۿ]/;
  var ATTRS = ['placeholder', 'title', 'aria-label', 'alt'];
  var SKIP = { SCRIPT: 1, STYLE: 1, TEXTAREA: 1, NOSCRIPT: 1 };
  var dict = window.KG_EN || { exact: {}, patterns: [] };
  var exact = dict.exact || {};
  var hasOwn = Object.prototype.hasOwnProperty;
  var pats = [];
  (dict.patterns || []).forEach(function (p) {
    try { pats.push({ re: new RegExp(p[0]), repl: p[1] }); } catch (e) { /* bad rule: skip */ }
  });
  var cache = new Map();

  function west(s) {
    return s.replace(/[٠-٩]/g, function (c) { return String.fromCharCode(c.charCodeAt(0) - 0x0660 + 48); });
  }

  // Captured group: exact word, a "،" list of exact words, or the group as-is (digits made Western).
  function group(g) {
    var t = g.trim();
    if (!t) return g;
    if (hasOwn.call(exact, t)) return exact[t];
    if (t.indexOf('،') > -1) {
      return t.split('،').map(function (x) {
        x = x.trim();
        return hasOwn.call(exact, x) ? exact[x] : x;
      }).join(', ');
    }
    return west(g);
  }

  function applyPattern(p, t) {
    var m = p.re.exec(t);
    if (!m) return null;
    return p.repl.replace(/\$(\d+)/g, function (_, n) {
      var g = m[+n];
      return g === undefined ? '' : group(g);
    });
  }

  function translateCore(t) {
    if (hasOwn.call(exact, t)) return exact[t];
    for (var i = 0; i < pats.length; i++) {
      var out = applyPattern(pats[i], t);
      if (out !== null) return out;
    }
    return null;
  }

  function cached(t) {
    var v = cache.get(t);
    if (v === undefined) { v = translateCore(t); cache.set(t, v); }
    return v;
  }

  // Returns the translated text, or null when nothing changed. Works line by line so
  // multi-line alert messages translate per line; surrounding whitespace is kept.
  function translateText(s) {
    if (typeof s !== 'string' || !AR.test(s)) return null;
    var changed = false;
    var out = s.split('\n').map(function (line) {
      var m = /^(\s*)([\s\S]*?)(\s*)$/.exec(line);
      var core = m[2];
      if (!core || !AR.test(core)) return line;
      var tr = cached(core);
      if (tr === null || tr === undefined) return line;
      changed = true;
      return m[1] + tr + m[3];
    });
    return changed ? out.join('\n') : null;
  }

  function translateNode(node) {
    var v = node.nodeValue;
    var out = translateText(v);
    if (out !== null && out !== v) node.nodeValue = out;
  }

  function translateEl(el) {
    for (var i = 0; i < ATTRS.length; i++) {
      var a = el.getAttribute(ATTRS[i]);
      if (a && AR.test(a)) {
        var out = translateText(a);
        if (out !== null && out !== a) el.setAttribute(ATTRS[i], out);
      }
    }
  }

  function walk(root) {
    if (root.nodeType === 3) { translateNode(root); return; }
    if (root.nodeType !== 1 || SKIP[root.nodeName]) return;
    translateEl(root);
    var c = root.firstChild;
    while (c) { var next = c.nextSibling; walk(c); c = next; }
  }

  function setHtmlLang() {
    var h = document.documentElement;
    if (h.getAttribute('lang') !== 'en') h.setAttribute('lang', 'en');
    if (h.getAttribute('dir') !== 'ltr') h.setAttribute('dir', 'ltr');
  }

  // Confirm and alert messages come from the app as plain strings.
  var nativeConfirm = window.confirm;
  var nativeAlert = window.alert;
  window.confirm = function (msg) { return nativeConfirm.call(window, kgT(msg)); };
  window.alert = function (msg) { return nativeAlert.call(window, kgT(msg)); };

  window.kgT = function (s) {
    if (typeof s !== 'string') return s;
    var out = translateText(s);
    return out === null ? s : out;
  };

  // Coalesce: when the page re-renders, translate only the added nodes and changed attributes.
  var observer = new MutationObserver(function (records) {
    for (var i = 0; i < records.length; i++) {
      var r = records[i];
      if (r.type === 'childList') {
        for (var j = 0; j < r.addedNodes.length; j++) walk(r.addedNodes[j]);
      } else if (r.type === 'characterData') {
        translateNode(r.target);
      } else if (r.type === 'attributes') {
        if (r.target === document.documentElement) setHtmlLang();
        else translateEl(r.target);
      }
    }
  });

  function start() {
    setHtmlLang();
    walk(document.documentElement);
    observer.observe(document.documentElement, {
      subtree: true,
      childList: true,
      characterData: true,
      attributes: true,
      attributeFilter: ATTRS.concat(['lang', 'dir'])
    });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', start);
  } else {
    start();
  }
})();
