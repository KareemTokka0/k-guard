'use strict';
// Game mode: while a full-screen game, film or presentation is in front, K Guard keeps quiet. Attacks are still
// stopped (kills, quarantine, firewall blocks happen as always), but no window pops over the game: notifications
// wait, and questions that would need an answer are answered with the safe choice (block) and listed afterwards.
// Heavy background work (update checks, the scheduled check-up) waits too. When the game closes, one summary.
//
// Detection is Windows' own answer (SHQueryUserNotificationState): 2 = busy (full-screen app), 3 = Direct3D
// full-screen game, 4 = presentation mode. The user can also switch it on by hand for a while.

const FULLSCREEN = new Set([2, 3, 4]);

function createGameMode({ worker, settings, save, log, now, onEnd } = {}) {
  const clock = now || Date.now;
  let auto = false; let autoApp = null; let since = 0; let timer = null; let running = false;
  let held = []; // { kind, title, body, time }
  const manualUntil = () => Number(settings.gameModeUntil) || 0;
  const autoOn = () => settings.gameModeAuto !== false;

  function active() { return (autoOn() && auto) || manualUntil() > clock(); }
  function status() {
    return { active: active(), auto: autoOn(), detected: auto, app: autoApp, since: active() ? since : null, manualUntil: manualUntil() > clock() ? manualUntil() : null, held: held.length };
  }

  let wasActive = false;
  function changed() {
    const on = active();
    if (on && !wasActive) { since = clock(); if (log) log('engine', 'info', { message: 'game mode on', app: autoApp, manual: manualUntil() > clock() }); }
    if (!on && wasActive) {
      const list = held; held = [];
      if (log) log('engine', 'info', { message: 'game mode off', minutes: Math.round((clock() - since) / 60000), held: list.length });
      if (onEnd) onEnd(list);
    }
    wasActive = on;
  }

  async function tick() {
    if (running) return; running = true;
    try {
      if (autoOn()) {
        let f = null; try { f = await worker.call('focus', {}, 5000); } catch { }
        if (f) {
          auto = FULLSCREEN.has(Number(f.quns));
          if (auto) autoApp = f.path ? String(f.path).split('\\').pop() : autoApp;
          else autoApp = null;
        }
      } else { auto = false; autoApp = null; }
      changed();
    } finally { running = false; }
  }

  return {
    active, status, tick,
    // Something that would interrupt the player: keep it for the summary.
    hold(item) { held.push({ ...item, time: new Date(clock()).toISOString() }); if (held.length > 200) held.shift(); },
    setManual(minutes) {
      const m = Math.max(0, Math.min(12 * 60, Number(minutes) || 0));
      settings.gameModeUntil = m ? clock() + m * 60000 : 0;
      if (save) save({ gameModeUntil: settings.gameModeUntil });
      changed();
      return status();
    },
    setAuto(on) { settings.gameModeAuto = !!on; if (save) save({ gameModeAuto: !!on }); if (!on) auto = false; changed(); return status(); },
    start(ms = 5000) { if (!timer) { timer = setInterval(() => tick().catch(() => {}), ms); tick().catch(() => {}); } },
    stop() { if (timer) clearInterval(timer); timer = null; }
  };
}

// The one notification shown when the game ends.
function summary(list) {
  if (!list.length) return null;
  const stops = list.filter((x) => x.kind !== 'question').length;
  const qs = list.filter((x) => x.kind === 'question');
  const parts = [];
  if (stops) parts.push(`${stops} تنبيه`);
  if (qs.length) parts.push(`${qs.length} برنامج اتمنع لحد ما تقرر (${qs.slice(0, 2).map((q) => q.name).filter(Boolean).join('، ')})`);
  return { title: 'وانت بتلعب، K Guard كان شغال', body: parts.join(' و') + '. التفاصيل في سجل K Guard.' };
}

module.exports = { createGameMode, summary, FULLSCREEN };
